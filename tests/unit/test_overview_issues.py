from datetime import datetime, timedelta

from sqlalchemy import event

from models import Alert, Device, db
from services.overview_issues import active_overview


_NOW = datetime(2026, 11, 29, 10)


def _device(session, octet, kind='computer'):
    device = Device(ip_address=f'192.168.1.{octet}', hostname=f'test-{octet}', device_type=kind)
    session.add(device)
    session.flush()
    return device


def _alert(session, device, alert_type, *, subtype=None, minutes=0, severity='warning', acknowledged=False,
           resolved=False, message='Observed condition'):
    alert = Alert(
        device_id=device.id, alert_type=alert_type, alert_subtype=subtype, message=message,
        severity=severity, acknowledged=acknowledged, resolved=resolved, created_at=_NOW + timedelta(minutes=minutes),
    )
    session.add(alert)
    session.flush()
    return alert


def test_groups_repeated_open_alerts_and_counts_resolved_repeats(db_session):
    device = _device(db_session, 21)
    oldest = _alert(db_session, device, 'security_new_service', subtype='port_443', minutes=-120, severity='high')
    latest = _alert(db_session, device, 'security_new_service', subtype='port_443', severity='low',
                    acknowledged=True, message='Most recent observation')
    another_port = _alert(db_session, device, 'security_new_service', subtype='port_22')
    _alert(db_session, device, 'security_new_service', subtype='port_443', minutes=-180, resolved=True)
    _alert(db_session, device, 'security_new_service', subtype='port_443', minutes=-60 * 24 * 8, resolved=True)
    _alert(db_session, device, 'security_new_service', subtype='port_443', minutes=60, resolved=True)
    _alert(db_session, device, 'device_recovery')
    _alert(db_session, device, 'wan_recovery')
    db_session.commit()

    result = active_overview(as_of=_NOW)
    first, second = result['issues']
    assert result['open_alerts'] == 5 and result['issue_count'] == 2
    assert result['connectivity'] is None
    assert first == {
        'title': 'New open port', 'message': 'Most recent observation', 'severity': 'high',
        'first_at': oldest.created_at.isoformat() + 'Z', 'last_at': latest.created_at.isoformat() + 'Z',
        'count': 2, 'recent_count': 3, 'alert_id': latest.id, 'device_id': device.id, 'device_name': 'test-21',
        'alert_type': 'security_new_service', 'alert_subtype': 'port_443', 'acknowledged': False,
    }
    assert second['alert_id'] == another_port.id and second['recent_count'] == 1
    assert Alert.query.count() == 8
    assert latest.acknowledged and not oldest.acknowledged


def test_order_limits_the_feed_and_preserves_total_group_count(db_session):
    ordinary = _device(db_session, 22)
    server = _device(db_session, 23, 'server')
    high = _alert(db_session, ordinary, 'high_latency', severity='high')
    gateway = _alert(db_session, server, 'gateway_down', minutes=-15)
    critical_device = _alert(db_session, server, 'device_down', minutes=-10)
    ordinary_device = _alert(db_session, ordinary, 'device_down')
    _alert(db_session, ordinary, 'new_device', severity='info')
    ongoing = _alert(db_session, server, 'performance', acknowledged=True, severity='critical')
    db_session.commit()

    result = active_overview(as_of=_NOW)
    assert result['issue_count'] == result['open_alerts'] == 6
    assert [row['alert_id'] for row in result['issues']] == [
        ongoing.id, high.id, gateway.id, critical_device.id, ordinary_device.id,
    ]


def test_connectivity_uses_only_nearby_open_down_records_and_keeps_their_issues(db_session):
    gateway = _device(db_session, 1, 'router')
    first = _device(db_session, 24)
    second = _device(db_session, 25)
    third = _device(db_session, 26)
    fourth = _device(db_session, 27)
    fifth = _device(db_session, 28)
    stale = _device(db_session, 29)
    unknown = _device(db_session, 30)
    _alert(db_session, gateway, 'gateway_down', severity='critical', minutes=-60)
    anchor = _alert(db_session, gateway, 'wan_down', severity='critical')
    _alert(db_session, gateway, 'device_down')
    _alert(db_session, first, 'device_down', minutes=-10)
    nearest = _alert(db_session, first, 'device_down', minutes=1, severity='high')
    _alert(db_session, second, 'device_down', minutes=-3)
    _alert(db_session, third, 'device_down', minutes=4)
    _alert(db_session, fourth, 'device_down', minutes=5)
    _alert(db_session, fifth, 'device_down', minutes=-15)
    _alert(db_session, stale, 'device_down', minutes=-16)
    _alert(db_session, unknown, 'device_down', resolved=True)
    _alert(db_session, unknown, 'high_latency')
    db_session.commit()

    result = active_overview(as_of=_NOW + timedelta(minutes=6))
    correlation = result['connectivity']
    assert correlation['alert_id'] == anchor.id and correlation['alert_type'] == 'wan_down'
    assert correlation['started_at'] == anchor.created_at.isoformat() + 'Z'
    assert correlation['related_count'] == 5
    assert [row['id'] for row in correlation['related_devices']] == [first.id, second.id, third.id, fourth.id]
    assert correlation['related_devices'][0] == {
        'id': first.id, 'name': 'test-24', 'alert_id': nearest.id, 'at': nearest.created_at.isoformat() + 'Z',
    }
    assert result['issue_count'] == 10
    assert any(row['alert_id'] == nearest.id for row in result['issues'])


def test_grouping_and_repeat_counts_take_two_reads(db_session):
    for octet in range(31, 43):
        device = _device(db_session, octet)
        _alert(db_session, device, 'device_down')
    db_session.commit()
    db.session.remove()

    statements = []

    def count_selects(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith('SELECT'):
            statements.append(statement)

    engine = db.engine
    event.listen(engine, 'before_cursor_execute', count_selects)
    try:
        result = active_overview(as_of=_NOW)
    finally:
        event.remove(engine, 'before_cursor_execute', count_selects)

    assert len(statements) == 2
    assert result['issue_count'] == 12 and len(result['issues']) == 5
