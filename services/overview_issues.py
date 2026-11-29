"""Read-only grouping of active alerts for Overview."""

from collections import defaultdict
from datetime import datetime, timedelta

from sqlalchemy import func
from sqlalchemy.orm import joinedload

from models import AVAILABILITY_ALERT_TYPES, Alert


_SEVERITY = {'critical': 5, 'high': 4, 'warning': 3, 'medium': 2, 'low': 1, 'info': 0}
_SIGNAL = {'gateway_down': 4, 'wan_down': 3, 'device_down': 2, 'high_latency': 1}
_RECOVERY_TYPES = {'device_recovery', 'wan_recovery', 'service_check_recovery'}
_CONNECTIVITY_TYPES = {'wan_down', 'gateway_down'}
_RELATED_WINDOW = timedelta(minutes=15)
_REPEAT_WINDOW = timedelta(days=7)


def _alert_key(alert):
    return alert.device_id, alert.alert_type, alert.alert_subtype


def _utc(value):
    return value.isoformat() + 'Z' if value is not None else None


def _group_severity(group):
    return max((alert.severity or 'info' for alert in group), key=lambda value: _SEVERITY.get(value, 0))


def _group_priority(group):
    latest = group[0]
    return (
        _SEVERITY.get(_group_severity(group), 0),
        any(not alert.acknowledged for alert in group),
        latest.device is not None and latest.device.is_critical,
        _SIGNAL.get(latest.alert_type, 0),
        latest.created_at or datetime.min,
        latest.id,
    )


def _connectivity(alerts):
    anchor = next((alert for alert in alerts if alert.alert_type in _CONNECTIVITY_TYPES and alert.created_at), None)
    if anchor is None:
        return None

    def distance(alert):
        return abs(alert.created_at - anchor.created_at)

    matches = sorted((
        alert for alert in alerts
        if alert.alert_type == 'device_down' and alert.device_id != anchor.device_id
        and alert.device is not None and alert.created_at and distance(alert) <= _RELATED_WINDOW
    ), key=lambda alert: (distance(alert), alert.device_id, -alert.id))

    related = {}
    for alert in matches:
        related.setdefault(alert.device_id, alert)
    return {
        'alert_id': anchor.id,
        'alert_type': anchor.alert_type,
        'started_at': _utc(anchor.created_at),
        'related_count': len(related),
        'related_devices': [
            {'id': alert.device_id, 'name': alert.device.display_name, 'alert_id': alert.id, 'at': _utc(alert.created_at)}
            for alert in list(related.values())[:4]
        ],
    }


def active_overview(*, as_of: datetime | None = None):
    """Group unresolved alerts in app context and count repeats over the last seven days (UTC)."""
    as_of = as_of or datetime.utcnow()
    alerts = Alert.query.options(joinedload(Alert.device)).filter(Alert.resolved.is_(False)).order_by(
        Alert.created_at.desc().nullslast(), Alert.id.desc()
    ).all()

    visible = [alert for alert in alerts if not (
        alert.alert_type in AVAILABILITY_ALERT_TYPES and alert.device is not None
        and alert.device.availability_expectation(at=as_of) != 'expected_online'
    )]
    groups = defaultdict(list)
    for alert in visible:
        if alert.alert_type not in _RECOVERY_TYPES and alert.alert_type != 'wan_slowdown':
            groups[_alert_key(alert)].append(alert)
    selected = sorted(groups.values(), key=_group_priority, reverse=True)[:5]

    repeats = {}
    if selected:
        device_ids = {group[0].device_id for group in selected}
        repeats = {
            (device_id, alert_type, subtype): count
            for device_id, alert_type, subtype, count in Alert.query.with_entities(
                Alert.device_id, Alert.alert_type, Alert.alert_subtype, func.count(Alert.id)
            ).filter(
                Alert.device_id.in_(device_ids),
                Alert.created_at.between(as_of - _REPEAT_WINDOW, as_of),
            ).group_by(Alert.device_id, Alert.alert_type, Alert.alert_subtype)
        }

    issues = []
    for group in selected:
        latest = group[0]
        first = next((alert.created_at for alert in reversed(group) if alert.created_at), None)
        issues.append({
            'title': 'Internet check failed' if latest.alert_type == 'wan_down' else latest.title,
            'message': latest.message,
            'severity': _group_severity(group),
            'first_at': _utc(first),
            'last_at': _utc(latest.created_at),
            'count': len(group),
            'recent_count': repeats.get(_alert_key(latest), 0),
            'alert_id': latest.id,
            'device_id': latest.device_id,
            'device_name': latest.device.display_name if latest.device else f'device #{latest.device_id}',
            'alert_type': latest.alert_type,
            'alert_subtype': latest.alert_subtype,
            'acknowledged': all(alert.acknowledged for alert in group),
        })
    return {
        'issues': issues,
        'issue_count': len(groups),
        'open_alerts': len(alerts),
        'connectivity': _connectivity(visible),
    }
