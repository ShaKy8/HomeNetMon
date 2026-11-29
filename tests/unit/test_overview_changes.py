from datetime import datetime, timedelta

from models import Alert, Device, DeviceIpHistory
from services.overview_changes import recent_overview_changes

AS_OF = datetime(2026, 11, 29, 12)
SINCE = AS_OF - timedelta(days=1)


def _alert(device, alert_type, timestamp, *, severity='warning', subtype=None, message=None, resolved=False):
    return Alert(
        device_id=device.id, alert_type=alert_type, alert_subtype=subtype, severity=severity,
        created_at=timestamp, message=message or alert_type, resolved=resolved,
        resolved_at=AS_OF if resolved else None,
    )


def test_window_counts_recorded_problems_and_verified_recoveries(db_session, sample_device):
    rows = [
        _alert(sample_device, 'device_down', SINCE, resolved=True),
        _alert(sample_device, 'device_down', SINCE + timedelta(seconds=1), resolved=True),
        _alert(sample_device, 'device_recovery', AS_OF - timedelta(minutes=1), severity='info', resolved=True),
        _alert(sample_device, 'wan_recovery', AS_OF, severity='info'),
        _alert(sample_device, 'wan_down', AS_OF + timedelta(seconds=1), severity='critical'),
        _alert(sample_device, 'informational_note', AS_OF, severity='info'),
    ]
    db_session.add_all(rows)
    db_session.commit()

    changes = recent_overview_changes(SINCE, AS_OF)

    assert changes['problems']['count'] == 1
    assert [item['alert_id'] for item in changes['problems']['items']] == [rows[1].id]
    assert changes['recoveries']['count'] == 2
    assert [item['alert_id'] for item in changes['recoveries']['items']] == [rows[3].id, rows[2].id]
    assert changes['recoveries']['items'][0]['happened_at'] == '2026-11-29T12:00:00Z'
    assert changes['devices'] == {'count': 0, 'items': []}


def test_service_changes_show_the_monitor_message_without_its_gateway_anchor(db_session, sample_device):
    down = _alert(sample_device, 'service_check_down', AS_OF - timedelta(minutes=2), message='DNS failed twice')
    recovered = _alert(sample_device, 'service_check_recovery', AS_OF, severity='info',
                       message='DNS is responding again', resolved=True)
    db_session.add_all([down, recovered])
    db_session.commit()

    changes = recent_overview_changes(SINCE, AS_OF)
    problem, recovery = changes['problems']['items'][0], changes['recoveries']['items'][0]
    assert (problem['alert_id'], problem['title']) == (down.id, 'Service check failed')
    assert (recovery['alert_id'], recovery['title']) == (recovered.id, 'Service check recovered')
    assert problem['device_name'] is None and recovery['device_name'] is None


def test_latest_alert_is_linked_and_counts_include_groups_outside_display_limit(db_session, sample_device):
    rows = [
        _alert(sample_device, 'performance', SINCE + timedelta(minutes=1), subtype='performance_warning'),
        _alert(sample_device, 'performance', SINCE + timedelta(minutes=2), subtype='performance_critical'),
        _alert(sample_device, 'device_down', AS_OF - timedelta(minutes=4), severity='medium'),
        _alert(sample_device, 'security_new_service', AS_OF - timedelta(minutes=3), severity='info', subtype='port_80'),
        _alert(sample_device, 'performance', AS_OF, subtype='performance_warning', severity='high'),
        _alert(sample_device, 'performance', AS_OF, subtype='performance_warning', message='Newest measurement'),
    ]
    db_session.add_all(rows)
    db_session.commit()

    problems = recent_overview_changes(SINCE, AS_OF)['problems']

    assert problems['count'] == 6
    assert [item['alert_id'] for item in problems['items']] == [rows[5].id, rows[3].id, rows[2].id]
    assert problems['items'][0] == {
        'title': 'Performance degraded', 'message': 'Newest measurement', 'happened_at': '2026-11-29T12:00:00Z',
        'count': 3, 'alert_id': rows[5].id, 'device_id': sample_device.id,
        'device_name': sample_device.display_name, 'alert_type': 'performance',
    }


def test_devices_mix_observed_address_changes_with_saved_discovery(db_session, sample_device):
    gateway = Device(ip_address='192.168.1.110', hostname='KitchenGateway', custom_name='Router')
    db_session.add(gateway)
    db_session.flush()
    discovery = _alert(sample_device, 'new_device', AS_OF - timedelta(minutes=1), severity='info')

    def address_change(device, old_ip, new_ip, minutes_ago):
        return DeviceIpHistory(
            device_id=device.id, old_ip_address=old_ip, new_ip_address=new_ip,
            change_detected_at=AS_OF - timedelta(minutes=minutes_ago),
        )

    db_session.add_all([
        discovery,
        address_change(gateway, '192.168.1.109', '192.168.1.110', 2),
        address_change(gateway, '192.168.1.108', '192.168.1.109', 3),
        address_change(gateway, None, '192.168.1.108', 4),
        address_change(gateway, '192.168.1.110', '192.168.1.110', 0),
        address_change(sample_device, '192.168.1.105', '192.168.1.100', 0),
    ])
    db_session.commit()

    changes = recent_overview_changes(SINCE, AS_OF)

    assert changes['problems'] == {'count': 0, 'items': []}
    assert changes['devices']['count'] == 3
    discovery_item, address_item = changes['devices']['items']
    assert discovery_item['alert_id'] == discovery.id and discovery_item['alert_type'] == 'new_device'
    assert address_item == {
        'title': 'IP address changed', 'message': '192.168.1.109 → 192.168.1.110',
        'happened_at': '2026-11-29T11:58:00Z', 'count': 2, 'alert_id': None,
        'device_id': gateway.id, 'device_name': 'Router', 'alert_type': None,
    }
