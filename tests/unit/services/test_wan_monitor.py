"""monitoring/wan_monitor.py: gateway + internet checks, alerting through AlertManager."""

from datetime import datetime, timedelta
import sqlite3
from unittest.mock import Mock, call, patch

import pytest

from flask import Flask

from models import Alert, Configuration, Device, WAN_SECONDARY_COLUMNS, WanCheck, _ensure_columns, db, init_db
from monitoring.alerts import AlertManager
from monitoring.wan_monitor import WanMonitor, detect_default_gateway
from monitoring.wan_quality import empty_quality, evaluate_quality


@pytest.fixture
def wan(app, db_session):
    monitor = WanMonitor(app)
    monitor._gateway_cache = ('192.168.1.1', 10 ** 12)     # skip `ip route`
    return monitor


def _pings(gateway, target, secondary=None):
    def fake(ip, timeout=2.0):
        return {'192.168.1.1': gateway, '1.1.1.1': target, '9.9.9.9': secondary}.get(ip)
    return fake


def test_check_writes_a_row_and_reports_up(app, wan):
    with app.app_context(), patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.2, 12.5)) as probe:
        state = wan.check_once(notify=False)
        assert probe.call_args_list == [call('192.168.1.1', 2.0), call('1.1.1.1', 3.0)]
    assert state['status'] == 'up' and state['internet_up'] and state['gateway_up']
    assert state['primary_up'] is True and state['secondary_up'] is None
    with app.app_context():
        row = WanCheck.query.first()
        assert row.internet_up and row.gateway_up and row.target == '1.1.1.1' and row.gateway_ip == '192.168.1.1'
        assert row.secondary_target is None and row.secondary_up is None and row.secondary_rtt_ms is None
        assert Device.query.filter_by(ip_address='192.168.1.1', device_type='router').count() == 1


def test_secondary_reply_keeps_internet_reachable_without_overwriting_primary(app, wan):
    with app.app_context(), patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.2, None, 0.0)) as probe:
        Configuration.set_value('wan_down_after_checks', '1')
        state = wan.check_once(notify=False)
        assert probe.call_args_list == [call('192.168.1.1', 2.0), call('1.1.1.1', 3.0), call('9.9.9.9', 2.0)]
        row = WanCheck.query.one()
        assert row.internet_up is False and row.target_rtt_ms is None
        assert row.secondary_up is True and row.secondary_rtt_ms == 0.0 and row.effective_internet_up is True
        assert Alert.query.count() == 0
        assert wan.status()['internet'] == {
            'up': True, 'target': '1.1.1.1', 'rtt_ms': None, 'primary_up': False,
            'secondary': {'target': '9.9.9.9', 'up': True, 'rtt_ms': 0.0},
        }
    assert state['status'] == 'up' and state['consecutive_failures'] == 0


def test_slowdown_notifies_once_and_closes_when_quality_recovers(app, wan, monkeypatch):
    manager = AlertManager(app)
    sender = Mock()
    monkeypatch.setattr(manager, 'send_alert_notifications', sender)
    monkeypatch.setattr(app, 'alert_manager', manager)

    normal = empty_quality()
    normal['evaluated_at'] = datetime.utcnow().isoformat() + 'Z'
    normal['gateway']['state'] = normal['external']['state'] = 'normal'
    degraded = {**normal, 'external': {**normal['external'], 'state': 'degraded', 'reasons': ['latency'],
                                      'recent': {'median_ms': 65}, 'baseline': {'median_ms': 14}}}
    samples = Mock(side_effect=[normal, degraded, degraded, degraded, normal])
    monkeypatch.setattr(wan, '_measure_quality', samples)
    with app.app_context(), patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, 14.0)):
        wan.check_once()
        wan.check_once()
        wan.check_once()
        alert = Alert.query.filter_by(alert_type='wan_slowdown').one()
        assert not alert.resolved and '65 ms' in alert.message and '14 ms' in alert.message
        sender.assert_called_once_with(alert)

        restarted = WanMonitor(app)
        restarted._gateway_cache = wan._gateway_cache
        monkeypatch.setattr(restarted, '_measure_quality', samples)
        restarted.check_once()
        assert Alert.query.filter_by(alert_type='wan_slowdown').count() == 1
        restarted.check_once()
        assert alert.resolved and alert.resolved_at is not None
        sender.assert_called_once()


def test_three_target_failures_raise_one_wan_down_alert(app, wan):
    with app.app_context(), patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, None)):
        for _ in range(4):
            state = wan.check_once(notify=False)
    assert state['status'] == 'down' and state['consecutive_failures'] == 4
    with app.app_context():
        alerts = Alert.query.filter_by(alert_type='wan_down').all()
        assert len(alerts) == 1 and alerts[0].severity == 'critical' and alerts[0].resolved is False
        gateway = Device.query.filter_by(ip_address='192.168.1.1').first()
        assert gateway is not None and gateway.device_type == 'router' and alerts[0].device_id == gateway.id
        assert Alert.query.filter_by(alert_type='gateway_down').count() == 0


def test_gateway_failure_raises_gateway_down_not_wan_down(app, wan):
    with app.app_context(), patch('monitoring.wan_monitor.ping_host', side_effect=_pings(None, None)):
        for _ in range(3):
            wan.check_once(notify=False)
    with app.app_context():
        assert Alert.query.filter_by(alert_type='gateway_down').count() == 1
        assert Alert.query.filter_by(alert_type='wan_down').count() == 0


def test_recovery_resolves_and_announces(app, wan):
    with app.app_context():
        with patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, None)):
            for _ in range(3):
                wan.check_once(notify=False)
        previous = Alert.query.filter_by(alert_type='wan_down').one()
        replacement = WanMonitor(app)
        replacement._gateway_cache = wan._gateway_cache
        other_gateway = Device(ip_address='192.168.1.2', device_type='router')
        db.session.add(other_gateway)
        db.session.flush()
        db.session.add(Alert(device_id=previous.device_id, alert_type='wan_recovery', alert_subtype='internet',
                             severity='info', message='Legacy recovery', created_at=previous.created_at))
        db.session.add(Alert(device_id=other_gateway.id, alert_type='wan_recovery', alert_subtype='internet',
                             severity='info', message='Unrelated recovery', created_at=previous.created_at,
                             resolved=True, resolved_at=previous.created_at))
        db.session.commit()
        with patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, None, 9.0)):
            state = replacement.check_once(notify=False)
            replacement.check_once(notify=False)
        assert state['status'] == 'up'
        down = Alert.query.filter_by(alert_type='wan_down').first()
        assert down.resolved is True
        recovery = Alert.query.filter_by(device_id=down.device_id, alert_type='wan_recovery', severity='info',
                                         resolved=True).one()
        assert recovery.created_at == down.resolved_at
        assert recovery.device_id == down.device_id and state['active_alert_id'] is None


def test_threshold_and_target_are_runtime_configurable(app, wan):
    with app.app_context():
        Configuration.set_value('wan_down_after_checks', '1')
        Configuration.set_value('wan_check_target', '9.9.9.9')
        db.session.commit()
        with patch('monitoring.wan_monitor.ping_host', side_effect=lambda ip, timeout=2.0: 1.0 if ip == '192.168.1.1' else None) as probe:
            state = wan.check_once(notify=False)
            assert probe.call_args_list == [call('192.168.1.1', 2.0), call('9.9.9.9', 3.0), call('8.8.8.8', 2.0)]
        assert state['target'] == '9.9.9.9' and state['status'] == 'down'
        assert state['secondary_target'] == '8.8.8.8' and state['secondary_up'] is False
        assert Alert.query.filter_by(alert_type='wan_down').count() == 1


def test_status_view_summarises_the_window(app, wan):
    with app.app_context():
        db.session.add(WanCheck(timestamp=datetime.utcnow() - timedelta(minutes=2), target='1.1.1.1', internet_up=False))
        db.session.commit()
        with patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, 10.0)):
            wan.check_once(notify=False)
        with patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, None, 15.0)):
            wan.check_once(notify=False)
        with patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, None)):
            wan.check_once(notify=False)
        view = wan.status(24)
    assert view['checks'] == 4 and view['availability_pct'] == 50.0 and view['avg_rtt_ms'] == 10.0
    assert view['primary_availability_pct'] == 25.0
    assert view['gateway']['ip'] == '192.168.1.1' and len(view['timeline']) == 4
    assert view['timeline'][0]['gateway_up'] is None and view['timeline'][0]['secondary_up'] is None
    assert view['timeline'][2]['internet_up'] is True and view['timeline'][2]['primary_up'] is False


def test_api_endpoint(client, app, wan, monkeypatch):
    monkeypatch.setattr(app, 'wan_monitor', wan)
    r = client.get('/api/monitoring/wan?hours=6')
    assert r.status_code == 200
    assert r.get_json()['hours'] == 6


def test_quality_is_evaluated_once_by_the_worker_and_reused_for_readers(client, app, wan, monkeypatch):
    monkeypatch.setattr(app, 'wan_monitor', wan)
    with (patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, 10.0)) as probe,
          patch('monitoring.wan_monitor.evaluate_quality', wraps=evaluate_quality) as evaluate,
          patch.object(app.socketio, 'emit') as emit):
        assert client.get('/api/monitoring/wan').get_json()['quality']['evaluated_at'] is None
        with app.app_context():
            quality = wan.check_once(notify=False)['quality']
        assert quality['gateway']['state'] == quality['external']['state'] == 'insufficient'
        assert quality['external']['recent'] == {'samples': 1, 'misses': 0, 'median_ms': 10.0}
        assert client.get('/api/monitoring/wan').get_json()['quality'] == quality
        event, payload = emit.call_args.args
        assert event == 'wan_status' and payload['quality'] == quality
        assert evaluate.call_count == 1 and probe.call_count == 2


def test_quality_failure_keeps_reachability_and_marks_evidence_unknown(app, wan):
    with (app.app_context(), patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, 10.0)),
          patch('monitoring.wan_monitor.evaluate_quality', side_effect=RuntimeError('test query failure'))):
        state = wan.check_once(notify=False)
        assert state['internet_up'] is True and state['status'] == 'up' and WanCheck.query.count() == 1
        assert state['quality']['gateway']['state'] == 'unknown'
        assert state['quality']['external']['target'] == '1.1.1.1'


@pytest.mark.parametrize(('first', 'first_check', 'second_check'), [
    ('wan_down', (1.0, None), (None, 8.0)),
    ('gateway_down', (None, None), (1.0, None)),
])
def test_gateway_and_external_symptom_shifts_keep_one_parent(app, wan, first, first_check, second_check):
    with app.app_context():
        Configuration.set_value('wan_down_after_checks', '2')
        with patch('monitoring.wan_monitor.ping_host', side_effect=_pings(*first_check)):
            wan.check_once(notify=False)
            started = wan.check_once(notify=False)
        restarted = WanMonitor(app)
        restarted._gateway_cache = wan._gateway_cache
        with patch('monitoring.wan_monitor.ping_host', side_effect=_pings(*second_check)):
            for _ in range(3):
                shifted = restarted.check_once(notify=False)
                assert shifted['status'] == 'down' and shifted['active_alert_type'] == first
                assert shifted['active_alert_id'] == started['active_alert_id']
        [parent] = Alert.query.filter(Alert.alert_type.in_(('wan_down', 'gateway_down'))).all()
        assert parent.id == started['active_alert_id'] and parent.resolved is False


def test_unknown_gateway_does_not_count_as_a_miss(app, wan, monkeypatch):
    monkeypatch.setattr(wan, 'gateway_ip', lambda: None)
    with app.app_context(), patch('monitoring.wan_monitor.ping_host', side_effect=_pings(None, 8.0)) as probe:
        Configuration.set_value('wan_down_after_checks', '1')
        state = wan.check_once(notify=False)
        assert probe.call_args_list == [call('1.1.1.1', 3.0)]
        assert state['internet_up'] is True and state['status'] == 'up'
        assert state['gateway_up'] is None and state['gateway_failures'] == 0
        assert Alert.query.count() == 0


def test_invalid_primary_is_an_unknown_observation(app, wan):
    with app.app_context(), patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, None)) as probe:
        Configuration.set_value('wan_check_target', 'ping.example.com')
        state = wan.check_once(notify=False)
        assert probe.call_args_list == [call('192.168.1.1', 2.0)]
        assert state['internet_up'] is None and state['consecutive_failures'] == 0
        assert WanCheck.query.one().effective_internet_up is None
        assert wan.status()['availability_pct'] is None


def test_a_stop_during_primary_ping_does_not_record_a_partial_check(app, wan):
    def probe(target, timeout):
        if target == '1.1.1.1':
            wan.stop()

    with app.app_context(), patch('monitoring.wan_monitor.ping_host', side_effect=probe) as ping:
        assert wan.check_once(notify=False)['last_check'] is None
        assert ping.call_args_list == [call('192.168.1.1', 2.0), call('1.1.1.1', 3.0)]
        assert WanCheck.query.count() == 0


def test_recovery_close_can_retry_without_a_second_recovery_alert(app, wan):
    with app.app_context():
        Configuration.set_value('wan_down_after_checks', '1')
        with patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, None)):
            wan.check_once(notify=False)
        parent = Alert.query.filter_by(alert_type='wan_down').one()
        with patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, 8.0)):
            with patch.object(app.alert_manager, 'resolve_alerts', side_effect=RuntimeError('transient error')):
                wan.check_once(notify=False)
            assert parent.resolved is False
            recorded = Alert.query.filter_by(alert_type='wan_recovery').one().created_at
            restarted = WanMonitor(app)
            restarted._gateway_cache = wan._gateway_cache
            restarted.check_once(notify=False)
        assert parent.resolved_at == recorded
        assert Alert.query.filter_by(alert_type='wan_recovery').count() == 1


def test_manually_resolving_does_not_open_same_incident_twice(app, wan):
    with app.app_context():
        Configuration.set_value('wan_down_after_checks', '1')
        with patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, None)):
            wan.check_once(notify=False)
            parent = Alert.query.filter_by(alert_type='wan_down').one()
            app.alert_manager.resolve_alerts(wan_alert_ids={parent.id})
            wan.check_once(notify=False)
            assert Alert.query.filter_by(alert_type='wan_down').count() == 1
        with patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, None, 9.0)):
            wan.check_once(notify=False)
        with patch('monitoring.wan_monitor.ping_host', side_effect=_pings(1.0, None)):
            wan.check_once(notify=False)
        assert Alert.query.filter_by(alert_type='wan_down').count() == 2


def test_legacy_schema_upgrade_leaves_secondary_observation_unknown(tmp_path):
    path = tmp_path / 'legacy.sqlite'
    with sqlite3.connect(path) as connection:
        connection.execute('CREATE TABLE wan_checks (id INTEGER PRIMARY KEY, timestamp DATETIME, gateway_ip VARCHAR(45), '
                           'gateway_rtt_ms FLOAT, gateway_up BOOLEAN, target VARCHAR(255), target_rtt_ms FLOAT, '
                           'internet_up BOOLEAN)')
        connection.execute("INSERT INTO wan_checks VALUES (1, '2026-11-28 11:30:00', NULL, NULL, 0, '1.1.1.1', NULL, 0)")
    old_app = Flask('wan_schema_test')
    old_app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{path}'
    init_db(old_app)
    with old_app.app_context():
        row = db.session.get(WanCheck, 1)
        assert row.internet_up is False and row.effective_internet_up is False
        assert row.secondary_target is None and row.secondary_up is None and row.secondary_rtt_ms is None
        assert _ensure_columns('wan_checks', WAN_SECONDARY_COLUMNS) == []


def test_watchdog_and_retention_know_the_monitor():
    from core.health import EXPECTED_THREADS
    from services import retention
    assert 'WanMonitor' in EXPECTED_THREADS
    assert any(r.table == 'wan_checks' for r in retention.RETENTION_TABLES)


def test_gateway_detection_parses_ip_route():
    with patch('monitoring.wan_monitor.subprocess.run') as run:
        run.return_value.stdout = 'default via 192.168.86.1 dev enp2s0 proto dhcp src 192.168.86.30 metric 100 \n'
        assert detect_default_gateway() == '192.168.86.1'
