"""Internet / gateway reachability monitor.

Every ``wan_check_interval`` seconds (default 60) it pings the default gateway
and the configured external target. A missed external reply is checked against
a second target. Each cycle records a ``WanCheck`` row, pushes ``wan_status``,
and uses sustained failures to open one connectivity alert until recovery.

Alerts need a device row (Alert.device_id is NOT NULL), so they attach to the
gateway's Device, created as a router if the scanner has not seen it yet.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import subprocess
import threading
import time
from datetime import datetime, timedelta

from core.health import record_heartbeat
from models import Alert, Configuration, Device, WanCheck, db
from monitoring.ping import ping_host
from monitoring.service_checks import CHECK_INTERVAL, ServiceChecks, read_settings
from monitoring.wan_quality import HISTORY_WINDOW, age_quality, empty_quality, evaluate_quality

logger = logging.getLogger(__name__)

DEFAULTS = {
    'wan_check_target': '1.1.1.1',
    'wan_check_interval': 60,
    'wan_down_after_checks': 3,
    'wan_gateway_ip': '',
}
SECONDARY_TARGET = '9.9.9.9'
ALTERNATE_SECONDARY_TARGET = '8.8.8.8'
CONNECTIVITY_ALERTS = ('wan_down', 'gateway_down')


def _literal_address(value):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _corroboration_target(primary):
    comparable = getattr(primary, 'ipv4_mapped', None) or primary
    if comparable == ipaddress.IPv4Address(SECONDARY_TARGET):
        return ALTERNATE_SECONDARY_TARGET
    return SECONDARY_TARGET


def detect_default_gateway() -> str | None:
    """IPv4 default gateway from the routing table (``ip -4 route show default``)."""
    try:
        out = subprocess.run(['ip', '-4', 'route', 'show', 'default'], capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        logger.debug(f"gateway detection failed: {e}")
        return None
    match = re.search(r'default via (\d+\.\d+\.\d+\.\d+)', out)
    return match.group(1) if match else None


class WanMonitor:
    def __init__(self, app=None):
        self.app = app
        self._stop_event = threading.Event()
        self.is_running = False
        self._gateway_cache: tuple[str | None, float] = (None, 0.0)
        self.service_checks = ServiceChecks()
        self.state = {
            'gateway_ip': None, 'gateway_up': None, 'gateway_rtt_ms': None,
            'target': None, 'internet_up': None, 'target_rtt_ms': None, 'primary_up': None,
            'secondary_target': None, 'secondary_up': None, 'secondary_rtt_ms': None,
            'consecutive_failures': 0, 'gateway_failures': 0,
            'active_alert_id': None, 'active_alert_type': None,
            'last_check': None, 'last_change': None, 'status': 'unknown',
            'quality': empty_quality(),
        }

    # ---- configuration --------------------------------------------------
    def setting(self, key, default=None):
        value = Configuration.get_value(key)
        if value in (None, ''):
            return DEFAULTS.get(key) if default is None else default
        return value

    def interval(self) -> int:
        try:
            return max(30, min(3600, int(self.setting('wan_check_interval'))))
        except (TypeError, ValueError):
            return DEFAULTS['wan_check_interval']

    def down_after(self) -> int:
        try:
            return max(1, min(20, int(self.setting('wan_down_after_checks'))))
        except (TypeError, ValueError):
            return DEFAULTS['wan_down_after_checks']

    def gateway_ip(self) -> str | None:
        override = (self.setting('wan_gateway_ip') or '').strip()
        if override:
            return override
        cached, at = self._gateway_cache
        if cached and time.time() - at < 3600:
            return cached
        detected = detect_default_gateway()
        self._gateway_cache = (detected, time.time())
        return detected

    # ---- one check --------------------------------------------------------
    def check_once(self, notify=True) -> dict:
        """Check reachability, corroborate an external miss, and update the incident."""
        previous = self.state
        if self._stop_event.is_set():
            return dict(previous)
        gateway = self.gateway_ip()
        if _literal_address(gateway) is None:
            gateway = None
        target = (self.setting('wan_check_target') or DEFAULTS['wan_check_target']).strip()
        primary = _literal_address(target)
        gateway_rtt = ping_host(gateway, 2.0) if gateway else None
        if self._stop_event.is_set():
            return dict(previous)
        target_rtt = ping_host(str(primary), 3.0) if primary else None
        secondary_target, secondary_rtt = None, None
        if primary and target_rtt is None and not self._stop_event.is_set():
            secondary_target = _corroboration_target(primary)
            secondary_rtt = ping_host(secondary_target, 2.0)
        if self._stop_event.is_set():
            return dict(previous)

        gateway_up = gateway_rtt is not None if gateway else None
        primary_up = target_rtt is not None if primary else None
        secondary_up = secondary_rtt is not None if secondary_target else None
        internet_up = secondary_up if secondary_target else primary_up
        now = datetime.utcnow()
        gateway_device = self._gateway_device(gateway) if gateway else None
        db.session.add(WanCheck(timestamp=now, gateway_ip=gateway, gateway_rtt_ms=gateway_rtt,
                                gateway_up=gateway_up is True, target=target if primary else None,
                                target_rtt_ms=target_rtt, internet_up=primary_up is True,
                                secondary_target=secondary_target, secondary_up=secondary_up,
                                secondary_rtt_ms=secondary_rtt))
        db.session.commit()

        s = dict(previous)
        s.update(gateway_ip=gateway, gateway_up=gateway_up, gateway_rtt_ms=gateway_rtt,
                 target=target, target_rtt_ms=target_rtt, internet_up=internet_up, primary_up=primary_up,
                 secondary_target=secondary_target, secondary_up=secondary_up, secondary_rtt_ms=secondary_rtt,
                 last_check=now.isoformat() + 'Z')
        prior_external_misses = previous['consecutive_failures'] if previous['target'] == target else 0
        prior_gateway_misses = previous['gateway_failures'] if previous['gateway_ip'] == gateway else 0
        s['consecutive_failures'] = prior_external_misses + 1 if internet_up is False else 0
        s['gateway_failures'] = prior_gateway_misses + 1 if gateway_up is False else 0

        active_alerts = self._open_alerts()
        restored = (internet_up is True and (gateway_up is True or
                    (gateway_up is None and all(alert.alert_type == 'wan_down' for alert in active_alerts))))
        threshold = self.down_after()
        sustained_failure = s['consecutive_failures'] >= threshold or s['gateway_failures'] >= threshold
        if sustained_failure or (active_alerts and not restored):
            s['status'] = 'down'
        elif restored:
            s['status'] = 'up'
        elif internet_up is None and gateway_up is None:
            s['status'] = 'unknown'
        else:
            s['status'] = 'degraded'

        try:
            active = self._alerting(s, gateway_device, active_alerts, restored, threshold, now, notify)
        except Exception as e:
            logger.error(f"WAN alerting failed: {e}")
            db.session.rollback()
            active = active_alerts[0] if active_alerts else None
        s['active_alert_id'] = active.id if active else None
        s['active_alert_type'] = active.alert_type if active else None
        if s['status'] != previous['status']:
            s['last_change'] = now.isoformat() + 'Z'
        s['quality'] = self._measure_quality(now, gateway, target if primary else None)
        self.state = s
        self._push()
        try:
            self._quality_alerting(s, previous, gateway_device, now, notify)
        except Exception as e:
            db.session.rollback()
            logger.warning(f'Could not update WAN slowdown alert: {e}')
        return dict(s)

    def _measure_quality(self, now, gateway, target):
        interval = DEFAULTS['wan_check_interval']
        try:
            interval = self.interval()
            rows = db.session.query(
                WanCheck.timestamp, WanCheck.gateway_ip, WanCheck.gateway_up, WanCheck.gateway_rtt_ms,
                WanCheck.target, WanCheck.internet_up, WanCheck.target_rtt_ms, WanCheck.secondary_up,
            ).filter(WanCheck.timestamp.between(now - HISTORY_WINDOW, now)).order_by(
                WanCheck.timestamp, WanCheck.id
            ).yield_per(512)
            return evaluate_quality(rows, as_of=now, gateway_ip=gateway, primary_target=target, check_interval=interval)
        except Exception as e:
            db.session.rollback()
            logger.warning(f'Could not evaluate WAN probe quality: {e}')
            return empty_quality(interval, gateway_ip=gateway, primary_target=target)

    def _quality_alerting(self, state, previous, device, now, notify):
        manager = getattr(self.app, 'alert_manager', None)
        if manager is None:
            return
        quality = state['quality']
        signals = ('gateway', 'external')
        active = Alert.query.filter_by(alert_type='wan_slowdown', resolved=False).first()
        if active:
            if state['status'] == 'down' or all(quality[signal]['state'] == 'normal' for signal in signals):
                manager.resolve_alerts(wan_alert_ids={active.id}, wan_resolved_at=now)
            return
        if device is None or state['status'] != 'up' or state['gateway_up'] is not True:
            return
        prior = previous['quality']
        if prior['evaluated_at'] is None or (previous['status'] == 'up' and any(
            prior[signal]['state'] == 'degraded' for signal in signals
        )):
            return
        evidence = []
        for label, signal in (('Gateway', 'gateway'), ('Primary external probe', 'external')):
            lane = quality[signal]
            if lane['state'] != 'degraded':
                continue
            recent, baseline = lane['recent'], lane['baseline']
            if 'latency' in lane['reasons']:
                evidence.append(f"{label} median reply {recent['median_ms']} ms over 30 minutes "
                                f"compared with {baseline['median_ms']} ms over the preceding week.")
            if 'misses' in lane['reasons']:
                evidence.append(f"{label} missed {recent['misses']} of {recent['samples']} checks in 30 minutes.")
        if evidence:
            manager.create_alert(device.id, 'wan_slowdown', 'warning', ' '.join(evidence), subtype='quality',
                                 notify=notify, created_at=now)

    # ---- alerts -------------------------------------------------------------
    def _gateway_device(self, gateway=None):
        gateway = gateway or self.state.get('gateway_ip')
        if not gateway:
            return None
        device = Device.query.filter_by(ip_address=gateway).first()
        if device is None:
            device = Device(ip_address=gateway, hostname='gateway', custom_name='Internet gateway',
                            device_type='router', is_monitored=True, last_seen=datetime.utcnow())
            db.session.add(device)
            db.session.flush()
        return device

    def _open_alerts(self):
        return Alert.query.filter(Alert.alert_type.in_(CONNECTIVITY_ALERTS), Alert.resolved.is_(False)).order_by(
            Alert.created_at, Alert.id
        ).all()

    def _alerting(self, s, device, active, restored, threshold, now, notify):
        manager = getattr(self.app, 'alert_manager', None)
        if active:
            parent = active[0]
            if manager is None or not restored:
                return parent
            # Record recovery before closing the incident so a restart between writes can retry the close.
            recorded = Alert.query.filter_by(device_id=parent.device_id, alert_type='wan_recovery',
                                             alert_subtype='internet', resolved=True).filter(
                Alert.created_at.between(parent.created_at, now)
            ).order_by(Alert.created_at, Alert.id).first()
            if recorded is None:
                responder = s['target'] if s['primary_up'] else s['secondary_target']
                manager.create_alert(parent.device_id, 'wan_recovery', 'info',
                                     f'Internet connectivity restored ({responder} replied)', subtype='internet',
                                     notify=notify, resolved=True, created_at=now)
            manager.resolve_alerts(wan_alert_ids={alert.id for alert in active},
                                   wan_resolved_at=recorded.created_at if recorded else now)
            return None

        if manager is None or device is None or s['status'] != 'down':
            return None
        previous = Alert.query.filter(Alert.alert_type.in_(CONNECTIVITY_ALERTS), Alert.resolved.is_(True)).order_by(
            Alert.created_at.desc(), Alert.id.desc()
        ).first()
        if previous:
            # Manually closing the alert does not start a second incident during the same outage.
            gateway_replied = WanCheck.gateway_up.is_(True)
            if previous.alert_type == 'wan_down':
                gateway_replied = gateway_replied | WanCheck.gateway_ip.is_(None)
            recovered = WanCheck.query.filter(
                WanCheck.timestamp > previous.created_at, gateway_replied,
                WanCheck.internet_up.is_(True) | WanCheck.secondary_up.is_(True),
            ).first()
            if recovered is None:
                return None
        if s['gateway_failures'] >= threshold:
            return manager.create_alert(device.id, 'gateway_down', 'critical',
                                        f"Gateway {s['gateway_ip']} missed {s['gateway_failures']} consecutive checks",
                                        subtype='gateway', notify=notify)
        return manager.create_alert(device.id, 'wan_down', 'critical',
                                    f"Both external targets ({s['target']} and {s['secondary_target']}) missed "
                                    f"{s['consecutive_failures']} consecutive checks", subtype='internet', notify=notify)

    def _push(self):
        socketio = getattr(self.app, 'socketio', None)
        if socketio is None:
            return
        try:
            state = self.state
            socketio.emit('wan_status', {**state, 'quality': age_quality(state['quality'], as_of=datetime.utcnow()),
                                         'service_checks': self.service_checks.snapshot(history=False)},
                          room='updates_monitoring_summary')
        except Exception as e:
            logger.debug(f"wan_status emit skipped: {e}")

    # ---- API view -----------------------------------------------------------
    def status(self, hours: int = 24) -> dict:
        now = datetime.utcnow()
        since = now - timedelta(hours=hours)
        rows = WanCheck.query.filter(WanCheck.timestamp >= since).order_by(WanCheck.timestamp.asc()).all()
        total = len(rows)
        observed = [row for row in rows if row.effective_internet_up is not None]
        up = sum(row.effective_internet_up for row in observed)
        primary_up = sum(row.internet_up for row in observed)
        rtts = [r.target_rtt_ms for r in rows if r.target_rtt_ms is not None]
        step = max(1, total // 200)
        timeline = [{'t': r.timestamp.isoformat() + 'Z', 'internet_up': r.effective_internet_up,
                     'primary_up': r.internet_up if r.target else None, 'secondary_target': r.secondary_target,
                     'secondary_up': r.secondary_up, 'secondary_rtt_ms': r.secondary_rtt_ms,
                     'gateway_up': r.gateway_up if r.gateway_ip else None,
                     'target_rtt_ms': r.target_rtt_ms, 'gateway_rtt_ms': r.gateway_rtt_ms}
                    for i, r in enumerate(rows) if i % step == 0]
        s = self.state
        secondary = ({'target': s['secondary_target'], 'up': s['secondary_up'], 'rtt_ms': s['secondary_rtt_ms']}
                     if s['secondary_target'] else None)
        return {
            'status': s['status'],
            'gateway': {'ip': s['gateway_ip'], 'up': s['gateway_up'], 'rtt_ms': s['gateway_rtt_ms']},
            'internet': {'target': s['target'], 'up': s['internet_up'], 'rtt_ms': s['target_rtt_ms'],
                         'primary_up': s['primary_up'], 'secondary': secondary},
            'consecutive_failures': s['consecutive_failures'],
            'active_alert_id': s['active_alert_id'],
            'active_alert_type': s['active_alert_type'],
            'last_check': s['last_check'],
            'last_change': s['last_change'],
            'hours': hours,
            'checks': total,
            'availability_pct': round(up / len(observed) * 100, 1) if observed else None,
            'primary_availability_pct': round(primary_up / len(observed) * 100, 1) if observed else None,
            'avg_rtt_ms': round(sum(rtts) / len(rtts), 1) if rtts else None,
            'check_interval': self.interval(),
            'quality': age_quality(s['quality'], as_of=now),
            'service_checks': self.service_checks.snapshot(history=False),
            'timeline': timeline,
        }

    # ---- loop ---------------------------------------------------------------
    def start_monitoring(self):
        self.is_running = True
        self._stop_event.clear()
        logger.info("Starting WAN monitor")
        next_wan = next_services = time.monotonic()
        while not self._stop_event.is_set():
            record_heartbeat('WanMonitor')
            if time.monotonic() >= next_wan:
                wait = DEFAULTS['wan_check_interval']
                try:
                    with self.app.app_context():
                        self.check_once()
                        wait = self.interval()
                except Exception as e:
                    logger.error(f"WAN check failed: {e}")
                    try:
                        with self.app.app_context():
                            db.session.rollback()
                    except Exception:
                        pass
                next_wan = time.monotonic() + wait

            if not self._stop_event.is_set() and time.monotonic() >= next_services:
                try:
                    with self.app.app_context():
                        settings = read_settings()
                    probes = self.service_checks.run(settings, self._stop_event)
                    with self.app.app_context():
                        self.service_checks.record(settings, probes)
                        self._push()
                        self.service_checks.alerts(getattr(self.app, 'alert_manager', None), self._gateway_device)
                except Exception as e:
                    logger.error(f"Service checks failed: {e}")
                next_services = time.monotonic() + CHECK_INTERVAL

            self._stop_event.wait(max(0, min(next_wan, next_services) - time.monotonic()))
        self.is_running = False

    def stop(self):
        self._stop_event.set()
