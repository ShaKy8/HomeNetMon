from datetime import datetime, timedelta
from unittest.mock import Mock

import pytest

from models import Alert, Configuration, Device, ServiceCheckSample, ServiceCheckTarget, WanCheck
from monitoring.service_checks import DNS_TIMEOUT_DETAIL


@pytest.fixture
def delivery(app, db_session, monkeypatch):
    gateway = Device(ip_address='192.168.1.1', device_type='router')
    db_session.add(gateway)
    db_session.flush()
    Configuration.set_value('push_notifications_enabled', 'true')
    Configuration.set_value('wan_check_interval', '60')
    sender = Mock(return_value=True)
    monkeypatch.setattr(app.alert_manager, 'send_push_notification', sender)
    return app.alert_manager, gateway, sender


def _wan(gateway, at, *, primary=False, secondary=False, gateway_up=True):
    return WanCheck(timestamp=at, gateway_ip=gateway.ip_address, gateway_up=gateway_up, target='1.1.1.1',
                    internet_up=primary, secondary_target='9.9.9.9' if secondary is not None else None,
                    secondary_up=secondary)


def _timeouts(db_session, first, second, *, kind='dns', first_detail=DNS_TIMEOUT_DETAIL):
    target = ServiceCheckTarget(monitor_id='service', revision='1', kind=kind, name='Check', target='example.com')
    db_session.add_all([
        ServiceCheckSample(target=target, timestamp=first, up=False, detail=first_detail,
                           response_ms=2000, consecutive_failures=1),
        ServiceCheckSample(target=target, timestamp=second, up=False, detail=DNS_TIMEOUT_DETAIL,
                           response_ms=2000, consecutive_failures=2, transition='outage', last_outage_at=first),
    ])
    db_session.commit()
    return target


@pytest.mark.parametrize('case', ['paired', 'stale', 'single_target', 'secondary_replied', 'intervening_reply',
                                  'answered_dns', 'http', 'parent_failed'])
def test_only_related_dns_timeouts_group_with_a_delivered_parent(db_session, delivery, case):
    manager, gateway, sender = delivery
    current = datetime.utcnow() - timedelta(seconds=10)
    first = current - timedelta(minutes=2)
    second = current - timedelta(seconds=1)
    timeout_first = first - timedelta(minutes=3) if case == 'stale' else first
    secondary = {'single_target': None, 'secondary_replied': True}.get(case, False)
    db_session.add_all([_wan(gateway, timeout_first), _wan(gateway, second, secondary=secondary)])
    if case == 'intervening_reply':
        db_session.add(_wan(gateway, current - timedelta(minutes=1), primary=True, secondary=None))
    _timeouts(db_session, first, current, kind='http' if case == 'http' else 'dns',
              first_detail='Hostname does not exist' if case == 'answered_dns' else DNS_TIMEOUT_DETAIL)

    sender.return_value = case != 'parent_failed'
    manager.create_alert(gateway.id, 'wan_down', 'critical', 'Both targets missed', created_at=second)
    sender.return_value = True
    child = manager.create_alert(gateway.id, 'service_check_down', 'warning', 'DNS failed', subtype='service',
                                 created_at=current)

    assert child.resolved is False
    assert child.notification_status == ('grouped' if case == 'paired' else 'sent')
    assert sender.call_count == (1 if case == 'paired' else 2)


@pytest.mark.parametrize('parent_type', ['gateway_down', 'wan_down'])
def test_gateway_device_alert_groups_but_another_lan_device_notifies(db_session, delivery, parent_type):
    manager, gateway, sender = delivery
    camera = Device(ip_address='192.168.1.29', device_type='camera')
    at = datetime.utcnow() - timedelta(seconds=1)
    db_session.add_all([camera, _wan(gateway, at, gateway_up=False)])
    db_session.commit()

    manager.create_alert(gateway.id, parent_type, 'critical', 'Connection issue', created_at=at)
    child = manager.create_alert(gateway.id, 'device_down', 'critical', 'Gateway ping failed')
    independent = manager.create_alert(camera.id, 'device_down', 'warning', 'Camera offline')
    assert child.notification_status == 'grouped' and not child.notification_sent
    assert independent.notification_status == 'sent'
    assert sender.call_count == 2


@pytest.mark.parametrize('delivery_succeeds', [True, False])
def test_dns_recovery_groups_only_with_its_delivered_parent_recovery(db_session, delivery, delivery_succeeds):
    manager, gateway, sender = delivery
    recovered = datetime.utcnow() - timedelta(seconds=1)
    failed = recovered - timedelta(minutes=2)
    first = failed - timedelta(minutes=2)
    dns_target = _timeouts(db_session, first, failed)
    db_session.add_all([_wan(gateway, first), _wan(gateway, failed),
                        _wan(gateway, recovered, primary=True, secondary=None)])
    db_session.commit()
    parent = manager.create_alert(gateway.id, 'gateway_down', 'critical', 'Gateway missed',
                                  created_at=failed)
    child = manager.create_alert(gateway.id, 'service_check_down', 'warning', 'DNS failed', subtype='service',
                                 created_at=failed)
    assert child.notification_status == 'grouped'

    sender.return_value = delivery_succeeds
    manager.create_alert(gateway.id, 'wan_recovery', 'info', 'Connection recovered', subtype='internet',
                         resolved=True, created_at=recovered)
    assert manager.resolve_alerts(wan_alert_ids={parent.id, child.id}, wan_resolved_at=recovered) == {'connectivity': 1}
    assert parent.resolved_at == recovered and not child.resolved
    manager.resolve_alerts(service_check_ids=set())
    sender.return_value = True
    db_session.add(ServiceCheckSample(target=dns_target, timestamp=recovered, up=True, detail='Resolved', response_ms=8,
                                      consecutive_failures=0, transition='recovery', last_outage_at=first))
    db_session.commit()
    alert = manager.create_alert(gateway.id, 'service_check_recovery', 'info', 'DNS restored', subtype='service',
                                 resolved=True, created_at=recovered)
    assert alert.notification_status == ('grouped' if delivery_succeeds else 'sent')
    assert Alert.query.count() == 4
