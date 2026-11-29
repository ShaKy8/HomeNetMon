"""Bounded DNS and LAN HTTP service checks, scheduled by WanMonitor."""

import hashlib
import http.client
import json
import re
import ssl
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import dns.exception
import dns.resolver
from sqlalchemy import case, func, select, tuple_

from core.host_policy import lan_service_url_problem
from models import Alert, Configuration, Device, ServiceCheckSample, ServiceCheckTarget, db
from services.device_counts import current_network_range

CHECK_INTERVAL = 120
CHECK_TIMEOUT = 2.0
DNS_KEY = 'service_check_dns_name'
HTTP_KEY = 'service_check_http_url'
MONITORS_KEY = 'service_check_monitors'
DEFAULT_DNS_NAME = 'example.com'
DNS_NAME_ERROR = 'Enter a DNS hostname, such as example.com.'
DNS_TIMEOUT_DETAIL = 'DNS query timed out'
MAX_NAMED_MONITORS = 6
MONITOR_NAME_LIMIT = 80
DOWN_AFTER = 2
HISTORY_HOURS = 24
HISTORY_LIMIT = 12
_HOST_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', re.IGNORECASE | re.ASCII)
_HTTP_STATUS = re.compile(rb'HTTP/1\.[01] ([1-5][0-9]{2})(?: |\r?$)')


def valid_dns_name(value):
    if not isinstance(value, str):
        return False
    name = value.removesuffix('.')
    return 0 < len(name) <= 253 and all(_HOST_LABEL.fullmatch(label) for label in name.split('.'))


def stored_monitors(value):
    """Decode only the canonical stored shape, including its server-issued revisions."""
    try:
        rows = json.loads(value)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(rows, list) or len(rows) > MAX_NAMED_MONITORS:
        return None
    ids = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {'id', 'revision', 'kind', 'name', 'target', 'enabled'}:
            return None
        if any(not isinstance(row[key], str) for key in ('id', 'revision', 'kind', 'name', 'target')):
            return None
        if (not re.fullmatch(r'[0-9a-f]{32}', row['id']) or not re.fullmatch(r'[0-9a-f]{32}', row['revision'])
                or row['id'] in ids or row['kind'] not in ('dns', 'http') or not isinstance(row['enabled'], bool)
                or not 0 < len(row['name']) <= MONITOR_NAME_LIMIT or not 0 < len(row['target']) <= 2048):
            return None
        ids.add(row['id'])
    return rows


def read_settings():
    keys = (DNS_KEY, HTTP_KEY, MONITORS_KEY)
    rows = {row.key: (row.value, row.version) for row in Configuration.query.filter(Configuration.key.in_(keys))}
    dns_name, dns_revision = rows.get(DNS_KEY, (DEFAULT_DNS_NAME, 0))
    http_url, http_revision = rows.get(HTTP_KEY, ('', 0))
    network_range = current_network_range()
    definitions = [
        {'id': 'legacy-dns', 'kind': 'dns', 'name': 'DNS lookup', 'target': dns_name, 'enabled': True,
         'revision': dns_revision, 'legacy': True},
        {'id': 'legacy-http', 'kind': 'http', 'name': 'Web service', 'target': http_url, 'enabled': bool(http_url),
         'revision': http_revision, 'legacy': True},
    ]
    definitions.extend({**row, 'legacy': False} for row in stored_monitors(rows.get(MONITORS_KEY, ('[]', 0))[0]) or [])
    for row in definitions:
        scope = network_range if row['kind'] == 'http' else ''
        token = f"{row['revision']}\0{row['kind']}\0{row['target']}\0{scope}"
        row['revision'] = hashlib.sha256(token.encode()).hexdigest()[:32]
        row['problem'] = None
        if row['enabled']:
            if row['kind'] == 'http':
                row['problem'] = lan_service_url_problem(row['target'], network_range)
            elif not valid_dns_name(row['target']):
                row['problem'] = DNS_NAME_ERROR
    return definitions


def check_dns(name):
    try:
        dns.resolver.resolve(name, 'A', lifetime=CHECK_TIMEOUT, search=False)
        return True, 'Resolved an IPv4 address'
    except dns.resolver.NXDOMAIN:
        return False, 'Hostname does not exist'
    except dns.resolver.NoAnswer:
        return False, 'No IPv4 address returned'
    except dns.exception.Timeout:
        return False, DNS_TIMEOUT_DETAIL
    except (dns.exception.DNSException, OSError):
        return False, 'DNS query failed'


def check_http(url):
    """Ask the validated address once and read only the response status line."""
    parsed = urlsplit(url)
    tls = ssl.create_default_context() if parsed.scheme == 'https' else None
    port = parsed.port or (443 if tls else 80)
    connection = http.client.HTTPConnection(parsed.hostname, port, timeout=CHECK_TIMEOUT)
    request_target = parsed.path or '/'
    if parsed.query:
        request_target += '?' + parsed.query
    deadline = time.monotonic() + CHECK_TIMEOUT

    def set_remaining_timeout():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        connection.sock.settimeout(remaining)

    try:
        connection.connect()
        if tls:
            set_remaining_timeout()
            connection.sock = tls.wrap_socket(connection.sock, server_hostname=parsed.hostname)
        set_remaining_timeout()
        connection.request('GET', request_target, headers={'Connection': 'close', 'Host': parsed.netloc})

        # A read timeout alone lets a peer keep the monitor busy by trickling bytes.
        line = b''
        while len(line) < 1024:
            set_remaining_timeout()
            chunk = connection.sock.recv(1024 - len(line))
            if not chunk:
                break
            line += chunk
            if b'\n' in line:
                match = _HTTP_STATUS.match(line.split(b'\n', 1)[0])
                if match:
                    code = int(match.group(1))
                    return 200 <= code < 300, f'HTTP {code}'
                break
        return False, 'Invalid HTTP response'
    except TimeoutError:
        return False, 'HTTP request timed out'
    except ssl.SSLCertVerificationError:
        return False, 'HTTPS certificate does not match or is untrusted'
    except (OSError, http.client.HTTPException):
        return False, 'HTTP connection failed'
    finally:
        connection.close()


def _result(check, target):
    started = time.monotonic()
    up, detail = check(target)
    return {'up': up, 'timestamp': _utc_now(), 'detail': detail,
            'response_ms': round((time.monotonic() - started) * 1000, 2)}


def _utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(value):
    return value.isoformat() + 'Z' if value is not None else None


def _sample(row):
    return {'up': row.up, 'checked_at': _iso(row.timestamp), 'detail': row.detail, 'response_ms': row.response_ms}


def _key(spec):
    return spec['id'], spec['revision']


def _probe_key(spec):
    target = spec['target']
    if spec['kind'] == 'dns':
        return ('dns', target.lower().removesuffix('.'))
    parsed = urlsplit(target)
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    return ('http', parsed.scheme, parsed.hostname, port, parsed.path or '/', parsed.query)


def _current_samples():
    latest_sample = (select(ServiceCheckSample.id).where(ServiceCheckSample.target_id == ServiceCheckTarget.id)
                     .order_by(ServiceCheckSample.timestamp.desc(), ServiceCheckSample.id.desc()).limit(1)
                     .correlate(ServiceCheckTarget).scalar_subquery())
    return db.session.execute(select(ServiceCheckTarget, ServiceCheckSample).outerjoin(
        ServiceCheckSample, ServiceCheckSample.id == latest_sample
    ).where(ServiceCheckTarget.active)).all()


def _history(definitions):
    cutoff = _utc_now() - timedelta(hours=HISTORY_HOURS)
    target = ServiceCheckTarget
    sample = ServiceCheckSample
    keys = [_key(spec) for spec in definitions]
    group = (target.monitor_id, target.revision)
    where = (tuple_(*group).in_(keys), sample.timestamp >= cutoff)
    aggregates = db.session.execute(select(
        *group, func.count(sample.id), func.sum(case((sample.up, 1), else_=0)),
        func.avg(case((sample.up, sample.response_ms)))
    ).select_from(sample).join(target, target.id == sample.target_id).where(*where).group_by(*group))
    summary = {
        (monitor_id, revision): (total, successful, latency)
        for monitor_id, revision, total, successful, latency in aggregates
    }
    listings = []
    for events_only in (False, True):
        ranked = select(
            *group, sample.timestamp, sample.up, sample.detail, sample.response_ms, sample.transition,
            func.row_number().over(partition_by=group, order_by=(sample.timestamp.desc(), sample.id.desc())).label('rank')
        ).select_from(sample).join(target, target.id == sample.target_id).where(*where)
        if events_only:
            ranked = ranked.where(sample.transition.is_not(None))
        bounded = ranked.subquery()
        by_monitor = {key: [] for key in keys}
        for row in db.session.execute(select(bounded).where(bounded.c.rank <= HISTORY_LIMIT).order_by(bounded.c.rank)):
            payload = _sample(row)
            if events_only:
                payload['transition'] = row.transition
            by_monitor[(row.monitor_id, row.revision)].append(payload)
        listings.append(by_monitor)
    return summary, *listings


def _status(spec, sample):
    if not spec['enabled']:
        return 'disabled'
    if spec['problem']:
        return 'invalid'
    if sample is None:
        return 'pending'
    if sample.up:
        return 'up'
    return 'down' if sample.consecutive_failures >= DOWN_AFTER else 'degraded'


class ServiceChecks:
    def run(self, settings, stop_event):
        probes = {}
        for spec in settings:
            if stop_event.is_set():
                break
            if not spec['enabled'] or spec['problem']:
                continue
            key = _probe_key(spec)
            if key not in probes:
                check = check_dns if spec['kind'] == 'dns' else check_http
                probes[key] = _result(check, spec['target'])
        return probes

    def record(self, settings, probes):
        """Commit samples and incident state together after the I/O, using current settings to reject stale work."""
        allowed = {_key(spec) for spec in read_settings() if spec['enabled'] and not spec['problem']}
        previous = {(target.monitor_id, target.revision): (target, sample) for target, sample in _current_samples()}
        for key, (target, _) in previous.items():
            if key not in allowed:
                target.active = False

        for spec in settings:
            key = _key(spec)
            if key not in allowed or not spec['enabled'] or spec['problem']:
                continue
            probe = probes.get(_probe_key(spec))
            if probe is None:
                continue
            target, last = previous.get(key, (None, None))
            if target is None or target.name != spec['name']:
                if target is not None:
                    target.active = False
                target = ServiceCheckTarget(monitor_id=spec['id'], revision=spec['revision'], kind=spec['kind'],
                                            name=spec['name'], target=spec['target'], created_at=probe['timestamp'])
                db.session.add(target)
            prior_failures = last.consecutive_failures if last else 0
            if (0 < prior_failures < DOWN_AFTER
                    and probe['timestamp'] - last.timestamp > timedelta(seconds=3 * CHECK_INTERVAL)):
                prior_failures = 0
            failures = 0 if probe['up'] else prior_failures + 1
            sample = ServiceCheckSample(target=target, **probe, consecutive_failures=failures,
                                        last_outage_at=last.last_outage_at if last else None,
                                        last_recovery_at=last.last_recovery_at if last else None)
            if failures == DOWN_AFTER:
                sample.last_outage_at = last.timestamp
                sample.transition = 'outage'
            elif probe['up'] and last and last.consecutive_failures >= DOWN_AFTER:
                sample.last_recovery_at = probe['timestamp']
                sample.transition = 'recovery'
            sample.alert_pending = sample.transition is not None
            db.session.add(sample)
        db.session.commit()

    def alerts(self, manager, get_gateway):
        if manager is None:
            return
        allowed = {_key(spec) for spec in read_settings() if spec['enabled'] and not spec['problem']}
        latest = {(target.monitor_id, target.revision): sample for target, sample in _current_samples()}
        active_outages = {
            key[0] for key, sample in latest.items() if key in allowed and sample and sample.consecutive_failures >= DOWN_AFTER
        }
        manager.resolve_alerts(service_check_ids=active_outages)

        pending = db.session.execute(select(ServiceCheckSample, ServiceCheckTarget).join(ServiceCheckTarget).where(
            ServiceCheckSample.alert_pending.is_(True)
        ).order_by(ServiceCheckSample.timestamp, ServiceCheckSample.id)).all()
        if not pending:
            return
        gateway = get_gateway()
        outstanding = {
            subtype for (subtype,) in db.session.query(Alert.alert_subtype).filter_by(
                alert_type='service_check_down', resolved=False
            )
        }
        for event, target in pending:
            key = target.monitor_id, target.revision
            current = latest.get(key) if key in allowed else None
            if event.transition == 'outage':
                actionable = (current and current.last_outage_at == event.last_outage_at
                              and target.monitor_id in active_outages)
                alert_type, severity = 'service_check_down', 'warning'
                message = f'{target.name} failed two consecutive service checks'
            else:
                actionable = (current and current.last_recovery_at == event.timestamp
                              and target.monitor_id not in active_outages)
                alert_type, severity = 'service_check_recovery', 'info'
                message = f'{target.name} is responding again'
            if not actionable:
                event.alert_pending = False
                continue

            anchor = gateway
            if anchor is None and target.kind == 'http':
                anchor = Device.query.filter_by(ip_address=urlsplit(target.target).hostname).first()
            if anchor is None:
                continue
            already_open = event.transition == 'outage' and target.monitor_id in outstanding
            already_created = db.session.query(Alert.id).filter_by(alert_type=alert_type, alert_subtype=target.monitor_id,
                                                                  created_at=event.timestamp).first()
            if not already_open and not already_created:
                manager.create_alert(anchor.id, alert_type, severity, message, subtype=target.monitor_id,
                                     resolved=event.transition == 'recovery', created_at=event.timestamp)
            event.alert_pending = False
        db.session.commit()

    def snapshot(self, *, history=True):
        definitions = read_settings()
        latest = {(target.monitor_id, target.revision): sample for target, sample in _current_samples()}
        summary, samples, events = _history(definitions) if history else ({}, {}, {})
        monitors = []
        for spec in definitions:
            key = _key(spec)
            sample = latest.get(key) if spec['enabled'] and not spec['problem'] else None
            row = {key: value for key, value in spec.items() if key != 'revision'}
            row.update(status=_status(spec, sample), latest=_sample(sample) if sample else None,
                       consecutive_failures=sample.consecutive_failures if sample else 0)
            if history:
                total, successful, latency = summary.get(key, (0, 0, None))
                row['history'] = {
                    'hours': HISTORY_HOURS, 'total_checks': total, 'successful_checks': successful,
                    'availability_pct': round(successful / total * 100, 2) if total else None,
                    'avg_response_ms': round(latency, 2) if latency is not None else None,
                    'last_outage_at': _iso(sample.last_outage_at) if sample else None,
                    'last_recovery_at': _iso(sample.last_recovery_at) if sample else None,
                    'samples': samples.get(key, []), 'events': events.get(key, []),
                }
            monitors.append(row)

        dns_check, http_check = monitors[:2]
        return {'dns_name': dns_check['target'], 'http_url': http_check['target'], 'http_problem': http_check['problem'],
                'check_interval': CHECK_INTERVAL, 'checks': {'dns': dns_check['latest'], 'http': http_check['latest']},
                'max_named_monitors': MAX_NAMED_MONITORS, 'monitors': monitors}
