"""Which alerts reach a phone, and when.

Alerts are always recorded (the Alerts page is the log); this policy only decides
whether ``AlertManager.send_alert_notifications`` pushes / mails / posts one, and
whether the scanner announces a finished scan. Runtime settings (Settings >
Alerts & notifications), read at send time so no reload hook is needed:

    notify_device_down       true   ``device_down``
    notify_device_recovery   false  ``device_recovery`` (off by default: the timeline shows it)
    notify_new_device        true   ``new_device``
    notify_security          true   ``security_*``
    notify_scan_complete     false  the "Network Scan Complete" push after every scan
    notify_quiet_hours_start ''     hour 0-23 (local clock); blank = no quiet hours
    notify_quiet_hours_end   ''     hour 0-23; the window may wrap midnight

Everything else (high_latency, performance, wan_down, gateway_down, wan_recovery)
is allowed by type. During quiet hours only ``critical`` alerts get through.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from flask import current_app
from sqlalchemy import or_

from models import Alert, Configuration, ServiceCheckSample, ServiceCheckTarget, WanCheck
from monitoring.service_checks import DNS_TIMEOUT_DETAIL

DEFAULTS = {
    'notify_device_down': 'true',
    'notify_device_recovery': 'false',
    'notify_new_device': 'true',
    'notify_security': 'true',
    'notify_scan_complete': 'false',
    'notify_quiet_hours_start': '',
    'notify_quiet_hours_end': '',
}
TYPE_KEYS = ('notify_device_down', 'notify_device_recovery', 'notify_new_device', 'notify_security',
             'notify_scan_complete')
_CONNECTIVITY_TYPES = ('wan_down', 'gateway_down')
_GROUPABLE_TYPES = ('device_down', 'device_recovery', 'service_check_down', 'service_check_recovery')


def _as_bool(value) -> bool:
    return str(value).strip().lower() in ('true', '1', 'yes', 'on')


def _as_hour(value) -> int | None:
    text = str(value if value is not None else '').strip()
    if text == '':
        return None
    try:
        hour = int(text)
    except ValueError:
        return None
    return hour if 0 <= hour <= 23 else None


def connectivity_notification_group(alert) -> int | None:
    """Return the delivered network incident that covers this notification, when observed."""
    if alert.alert_type not in _GROUPABLE_TYPES or not alert.created_at:
        return None
    gateway_ip = alert.device.ip_address if alert.device else None
    wan_monitor = getattr(current_app, 'wan_monitor', None)
    if not gateway_ip or wan_monitor is None:
        return None

    at = alert.created_at
    is_dns = alert.alert_type.startswith('service_')
    recovering = alert.alert_type in ('device_recovery', 'service_check_recovery')
    freshness = timedelta(seconds=min(180, 2 * wan_monitor.interval()))

    def last_wan(time):
        row = WanCheck.query.filter(WanCheck.timestamp.between(time - freshness, time)).order_by(
            WanCheck.timestamp.desc(), WanCheck.id.desc()
        ).first()
        return row if row and row.gateway_ip == gateway_ip else None

    latest = last_wan(at)
    if latest is None:
        return None
    if is_dns:
        event = ServiceCheckSample.query.join(ServiceCheckTarget).filter(
            ServiceCheckTarget.monitor_id == alert.alert_subtype, ServiceCheckTarget.kind == 'dns',
            ServiceCheckSample.timestamp == at,
            ServiceCheckSample.transition == ('recovery' if recovering else 'outage'),
        ).first()
        if event is None or event.last_outage_at is None:
            return None
    parents = Alert.query.filter(
        Alert.device_id == alert.device_id, Alert.alert_type.in_(_CONNECTIVITY_TYPES), Alert.notification_status == 'sent',
    )
    if recovering:
        if not latest.gateway_up or not (latest.internet_up or latest.secondary_up):
            return None
        prior = Alert.query.filter_by(
            device_id=alert.device_id, alert_type='service_check_down' if is_dns else 'device_down',
            alert_subtype=alert.alert_subtype,
        ).filter(Alert.created_at < at).order_by(Alert.created_at.desc(), Alert.id.desc()).first()
        if prior is None or prior.notification_status != 'grouped' or (is_dns and prior.created_at < event.last_outage_at):
            return None
        parent = parents.filter(
            Alert.created_at <= prior.created_at, Alert.resolved_at >= prior.created_at,
            Alert.resolved_at.between(at - freshness, at), Alert.resolved.is_(True),
        ).order_by(Alert.created_at.desc(), Alert.id.desc()).first()
        if parent and Alert.query.filter_by(device_id=alert.device_id, alert_type='wan_recovery',
                                           created_at=parent.resolved_at, notification_status='sent').first():
            return parent.id
        return None

    if is_dns:
        first = last_wan(event.last_outage_at)
        if event.detail != DNS_TIMEOUT_DETAIL or first is None:
            return None
        failed = ServiceCheckSample.query.join(ServiceCheckTarget).filter(
            ServiceCheckTarget.monitor_id == alert.alert_subtype, ServiceCheckTarget.kind == 'dns',
            ServiceCheckTarget.revision == event.target.revision,
            ServiceCheckSample.timestamp == event.last_outage_at, ServiceCheckSample.detail == DNS_TIMEOUT_DETAIL,
        ).first()
        if failed is None or any(row.internet_up or row.secondary_up is not False for row in (first, latest)):
            return None
        if WanCheck.query.filter(
            WanCheck.timestamp.between(first.timestamp, latest.timestamp),
            or_(WanCheck.internet_up.is_(True), WanCheck.secondary_up.is_(True), WanCheck.gateway_ip != gateway_ip),
        ).first():
            return None
    elif latest.gateway_up:
        return None

    parent = parents.filter(Alert.created_at <= at, Alert.resolved.is_(False)).order_by(
        Alert.created_at.desc(), Alert.id.desc()
    ).first()
    return parent.id if parent else None


@dataclass
class NotificationPolicy:
    device_down: bool = True
    device_recovery: bool = False
    new_device: bool = True
    security: bool = True
    scan_complete: bool = False
    quiet_start: int | None = None
    quiet_end: int | None = None

    @classmethod
    def load(cls) -> 'NotificationPolicy':
        """Read the runtime settings (must run inside an app context)."""
        def setting(key):
            value = Configuration.get_value(key)
            return DEFAULTS[key] if value is None else value
        return cls(
            device_down=_as_bool(setting('notify_device_down')),
            device_recovery=_as_bool(setting('notify_device_recovery')),
            new_device=_as_bool(setting('notify_new_device')),
            security=_as_bool(setting('notify_security')),
            scan_complete=_as_bool(setting('notify_scan_complete')),
            quiet_start=_as_hour(setting('notify_quiet_hours_start')),
            quiet_end=_as_hour(setting('notify_quiet_hours_end')),
        )

    def in_quiet_hours(self, now: datetime | None = None) -> bool:
        """Local wall clock; both hours set and different, window may wrap midnight."""
        if self.quiet_start is None or self.quiet_end is None or self.quiet_start == self.quiet_end:
            return False
        hour = (now or datetime.now()).hour
        if self.quiet_start < self.quiet_end:
            return self.quiet_start <= hour < self.quiet_end
        return hour >= self.quiet_start or hour < self.quiet_end

    def allows(self, alert_type: str, severity: str = 'warning', now: datetime | None = None) -> tuple[bool, str]:
        """(allowed, reason) for one alert; reason is '' when allowed."""
        alert_type = alert_type or ''
        if alert_type == 'device_down' and not self.device_down:
            return False, 'device-down notifications are off'
        if alert_type == 'device_recovery' and not self.device_recovery:
            return False, 'recovery notifications are off'
        if alert_type == 'new_device' and not self.new_device:
            return False, 'new-device notifications are off'
        if alert_type.startswith('security_') and not self.security:
            return False, 'security notifications are off'
        if severity != 'critical' and self.in_quiet_hours(now):
            return False, f'quiet hours ({self.quiet_start:02d}:00-{self.quiet_end:02d}:00)'
        return True, ''

    def allows_event(self, event: str, now: datetime | None = None) -> bool:
        """Non-alert pushes: 'scan_complete'."""
        if event == 'scan_complete':
            return self.scan_complete and not self.in_quiet_hours(now)
        return not self.in_quiet_hours(now)
