"""Summarize recorded changes for Overview in a caller-supplied UTC window."""

from datetime import datetime
from heapq import merge
from operator import itemgetter

from sqlalchemy import or_
from sqlalchemy.orm import joinedload, load_only

from models import Alert, Device, DeviceIpHistory

RECOVERY_TYPES = ('device_recovery', 'wan_recovery', 'service_check_recovery')
PROBLEM_SEVERITIES = ('critical', 'high', 'warning', 'medium')
SECURITY_TYPES = ('security_new_service', 'security_suspicious_port')
DEVICE_FIELDS = (
    Device.id, Device.custom_name, Device.hostname, Device.ip_address,
    Device.mac_address, Device.vendor, Device.device_type, Device.critical_override,
)
ITEM_LIMIT = 3


def recent_overview_changes(since: datetime, as_of: datetime) -> dict:
    """Count saved events in (since, as_of] and show the latest group summaries."""
    alerts = Alert.query.options(
        load_only(Alert.id, Alert.device_id, Alert.alert_type, Alert.alert_subtype, Alert.message, Alert.created_at),
        joinedload(Alert.device).load_only(*DEVICE_FIELDS),
    ).filter(
        Alert.created_at > since,
        Alert.created_at <= as_of,
        or_(
            Alert.severity.in_(PROBLEM_SEVERITIES),
            Alert.alert_type.in_(RECOVERY_TYPES + SECURITY_TYPES + ('new_device',)),
        ),
    ).order_by(Alert.created_at.desc(), Alert.id.desc()).yield_per(100)
    ip_changes = DeviceIpHistory.query.options(
        load_only(DeviceIpHistory.id, DeviceIpHistory.device_id, DeviceIpHistory.old_ip_address,
                  DeviceIpHistory.new_ip_address, DeviceIpHistory.change_detected_at),
        joinedload(DeviceIpHistory.device, innerjoin=True).load_only(*DEVICE_FIELDS),
    ).filter(
        DeviceIpHistory.change_detected_at > since,
        DeviceIpHistory.change_detected_at <= as_of,
        DeviceIpHistory.old_ip_address.isnot(None),
        DeviceIpHistory.old_ip_address != DeviceIpHistory.new_ip_address,
    ).order_by(DeviceIpHistory.change_detected_at.desc(), DeviceIpHistory.id.desc()).yield_per(100)

    groups = {category: {} for category in ('problems', 'recoveries', 'devices')}
    counts = dict.fromkeys(groups, 0)
    events = merge(
        ((alert.created_at, alert.id, alert) for alert in alerts),
        ((change.change_detected_at, change.id, change) for change in ip_changes if change.device.is_critical),
        key=itemgetter(0, 1), reverse=True,
    )
    # The first event for each group is its newest. Only the groups we display need to keep their rows.
    for happened_at, _, event in events:
        is_alert = isinstance(event, Alert)
        alert_type = event.alert_type if is_alert else None
        if alert_type in RECOVERY_TYPES:
            category = 'recoveries'
        elif alert_type in (None, 'new_device'):
            category = 'devices'
        else:
            category = 'problems'

        counts[category] += 1
        items = groups[category]
        group = (event.device_id, alert_type, event.alert_subtype if is_alert else None)
        if group in items:
            items[group]['count'] += 1
        elif len(items) < ITEM_LIMIT:
            if is_alert:
                title = 'Internet check failed' if alert_type == 'wan_down' else event.title
                message = event.message
            else:
                title = 'IP address changed'
                message = f'{event.old_ip_address} → {event.new_ip_address}'
            device = None if alert_type in ('service_check_down', 'service_check_recovery') else event.device
            items[group] = {
                'title': title,
                'message': message,
                'happened_at': happened_at.isoformat() + 'Z',
                'count': 1,
                'alert_id': event.id if is_alert else None,
                'device_id': device.id if device else None,
                'device_name': device.display_name if device else None,
                'alert_type': alert_type,
            }

    return {category: {'count': counts[category], 'items': list(items.values())} for category, items in groups.items()}
