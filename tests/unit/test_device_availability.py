from datetime import datetime, timedelta
from unittest.mock import Mock

import pytest

from models import Alert, Device, PerformanceMetrics
from monitoring.alerts import AlertManager
from services.device_counts import monitored_devices, summarize
from services.overview_issues import active_overview
from services.performance_monitor import PerformanceMonitor


def test_expected_state_keeps_presence_and_type_defaults(db_session):
    now = datetime.utcnow()
    last_seen = now - timedelta(hours=2)
    phone = Device(ip_address='192.168.1.17', device_type='phone', last_seen=last_seen)
    db_session.add(phone)
    db_session.flush()

    assert phone.is_critical is False and phone.alerts_on_down is False
    assert phone.availability_expectation(at=now) == 'expected_online'
    assert phone.to_dict_fast()['may_sleep'] is False

    phone.critical_override = True
    phone.alert_on_down = False
    phone.may_sleep = True
    phone.maintenance_until = now + timedelta(hours=1)
    assert phone.is_critical is True and phone.alerts_on_down is False
    assert phone.availability_expectation(at=now) == 'maintenance'
    assert phone.availability_expectation(at=phone.maintenance_until) == 'may_sleep'

    detail = phone.to_dict()
    fast = phone.to_dict_fast()
    for field in ('critical_override', 'is_critical', 'may_sleep', 'maintenance_until', 'availability_expectation',
                  'last_seen', 'status', 'is_monitored', 'alerts_on_down'):
        assert detail[field] == fast[field]
    assert detail['status'] == 'down'
    assert detail['last_seen'] == last_seen.isoformat() + 'Z'
    assert detail['maintenance_until'] == phone.maintenance_until.isoformat() + 'Z'


@pytest.mark.parametrize('may_sleep,maintenance', [(True, False), (False, True)])
def test_availability_alarm_pipeline_pauses_only_ping_alerts(app, db_session, monkeypatch, may_sleep, maintenance):
    now = datetime.utcnow()
    device = Device(ip_address='192.168.1.40', device_type='computer', may_sleep=may_sleep,
                    maintenance_until=now + timedelta(hours=1) if maintenance else None)
    db_session.add(device)
    db_session.commit()
    manager = AlertManager(app)
    notify = Mock()
    monkeypatch.setattr(manager, 'send_alert_notifications', notify)
    monkeypatch.setattr(manager, '_emit_alert_update', Mock())

    for alert_type in ('device_down', 'high_latency', 'performance'):
        assert manager.create_alert(device.id, alert_type, 'warning', 'Ping issue') is None
    notify.assert_not_called()
    assert Alert.query.count() == 0

    alert = manager.create_alert(device.id, 'security_new_service', 'warning', 'New port')
    assert alert is not None
    notify.assert_called_once_with(alert)

    device.may_sleep = False
    device.maintenance_until = now - timedelta(minutes=1)
    db_session.commit()
    resumed = manager.create_alert(device.id, 'high_latency', 'warning', 'New ping issue')
    assert resumed is not None
    assert notify.call_count == 2


def test_overview_keeps_recorded_alerts_and_counts_only_expected_critical_devices(db_session):
    now = datetime.utcnow()
    seen = now - timedelta(hours=2)
    sleeping = Device(ip_address='192.168.1.1', last_seen=seen, may_sleep=True)
    maintenance = Device(ip_address='192.168.1.64', last_seen=now, maintenance_until=now + timedelta(hours=1))
    demoted = Device(ip_address='192.168.1.16', hostname='gateway', critical_override=False, last_seen=seen)
    promoted = Device(ip_address='192.168.1.38', critical_override=True, last_seen=seen)
    db_session.add_all([sleeping, maintenance, demoted, promoted])
    db_session.flush()
    specs = [(sleeping, 'device_down'), (sleeping, 'security_new_service'), (maintenance, 'high_latency'),
             (maintenance, 'wan_down'), (maintenance, 'performance'), (promoted, 'device_down')]
    alerts = [Alert(device_id=device.id, alert_type=kind, severity='warning', message=kind, created_at=now)
              for device, kind in specs]
    db_session.add_all(alerts)
    db_session.commit()

    counts = summarize()
    assert (counts['critical_devices'], counts['critical_devices_up'], counts['critical_devices_paused']) == (1, 0, 2)
    assert [item['id'] for item in counts['critical_attention']] == [promoted.id]
    assert {device.id for device in monitored_devices()} == {sleeping.id, maintenance.id, demoted.id, promoted.id}
    assert (counts['devices_up'], counts['devices_down'], counts['active_alerts']) == (1, 3, len(alerts))

    overview = active_overview(as_of=now)
    assert overview['open_alerts'] == len(alerts)
    assert {item['alert_id'] for item in overview['issues']} == {alerts[i].id for i in (1, 3, 5)}
    assert [item['alert_id'] for item in overview['connectivity']['related_devices']] == [alerts[5].id]
    assert all(not alert.resolved for alert in alerts)


def test_performance_check_skips_sleeping_device_before_creating_a_candidate(app, monkeypatch):
    device = Device(may_sleep=True, alert_on_down=True)
    monitor = PerformanceMonitor(app=app)
    candidate = Mock(return_value=True)
    monkeypatch.setattr(monitor, '_should_create_alert', candidate)
    monkeypatch.setattr(monitor, '_create_performance_alert', Mock())
    poor = PerformanceMetrics(health_score=5, responsiveness_score=5, reliability_score=5)
    monitor._check_performance_alerts(device, poor)
    candidate.assert_not_called()


def test_cached_device_list_reflects_expired_maintenance(client, monkeypatch):
    expired = (datetime.utcnow() - timedelta(seconds=1)).isoformat() + 'Z'
    cached = {'id': 71, 'ip_address': '192.168.1.71', 'maintenance_until': expired, 'may_sleep': True,
              'availability_expectation': 'maintenance'}
    monkeypatch.setattr('api.devices.get_cached_device_list', lambda _: [cached])
    response = client.get('/api/devices?per_page=10')
    row = response.get_json()['devices'][0]
    assert row['availability_expectation'] == 'may_sleep'
    assert row['maintenance_until'] == expired
    assert cached['availability_expectation'] == 'maintenance'
