"""End-to-end checks over every API route a page, script or health check calls.

Runs against the Flask test client with the shared conftest fixtures. Covers the
envelope each route returns (the two envelope styles documented in CLAUDE.md), the
write paths with CSRF, validation, and the rate-limit tiers. This suite is a CI
gate; the previous api/integration suites targeted routes that never existed.
"""

import csv
import io
from datetime import datetime, timedelta, timezone
from threading import Event, current_thread
from types import SimpleNamespace

import pytest

from models import Alert, Configuration, Device, DeviceIpHistory, DiscoveryRun, MonitoringData, WanCheck, db


def _token(client):
    return client.get('/api/csrf-token').get_json()['csrf_token']


def _hdr(client):
    return {'X-CSRF-Token': _token(client)}


@pytest.fixture
def device(db_session):
    d = Device(ip_address='192.168.1.21', mac_address='00:11:22:33:44:21', hostname='integ-1', device_type='computer',
               is_monitored=True, last_seen=datetime.utcnow())
    db_session.add(d)
    db_session.commit()
    now = datetime.utcnow()
    db_session.add_all(MonitoringData(device_id=d.id, response_time=float(5 + i), timestamp=now - timedelta(minutes=i)) for i in range(5))
    db_session.add(Alert(device_id=d.id, alert_type='device_down', severity='warning', message='integration alert'))
    db_session.commit()
    return d


class TestDevices:

    def test_list_and_detail(self, client, device):
        body = client.get('/api/devices').get_json()
        assert body['success'] is True and body['total'] == 1
        assert body['devices'][0]['display_name'] == 'integ-1' and 'tags' in body['devices'][0]
        detail = client.get(f'/api/devices/{device.id}').get_json()
        assert detail['success'] is True and detail['device']['id'] == device.id
        assert 'uptime_percentage' in detail['device']

    def test_create_update_delete(self, client, app, db_session):
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(app._scanner, 'resolve_hostname', lambda ip: None)
            r = client.post('/api/devices', json={'ip_address': '192.168.1.22', 'custom_name': 'New', 'tags': 'a,b'}, headers=_hdr(client))
        assert r.status_code == 201
        new_id = r.get_json()['device']['id']
        r = client.put(f'/api/devices/{new_id}', json={'custom_name': 'Renamed', 'is_monitored': False}, headers=_hdr(client))
        assert r.status_code == 200
        assert client.get(f'/api/devices/{new_id}').get_json()['device']['custom_name'] == 'Renamed'
        assert client.delete(f'/api/devices/{new_id}', headers=_hdr(client)).status_code == 200
        assert client.get(f'/api/devices/{new_id}').status_code == 404

    def test_create_rejects_bad_and_duplicate_ip(self, client, device):
        assert client.post('/api/devices', json={'ip_address': 'nope'}, headers=_hdr(client)).status_code == 400
        assert client.post('/api/devices', json={'ip_address': device.ip_address}, headers=_hdr(client)).status_code == 400

    def test_update_rejects_unknown_fields(self, client, device):
        r = client.put(f'/api/devices/{device.id}', json={'evil': 1}, headers=_hdr(client))
        assert r.status_code == 400

    def test_history_csv_types_ip_history(self, client, device):
        r = client.get(f'/api/devices/{device.id}/history.csv')
        assert r.status_code == 200 and r.mimetype == 'text/csv'
        assert 'computer' in client.get('/api/devices/types').get_json()['types']
        body = client.get(f'/api/devices/{device.id}/ip-history').get_json()
        assert body['success'] and body['device_id'] == device.id and isinstance(body['ip_history'], list)

    def test_ping_bulk_update_scan_status(self, client, device):
        r = client.post(f'/api/devices/{device.id}/ping', json={}, headers=_hdr(client))
        assert r.status_code == 200 and r.get_json()['success']
        r = client.post('/api/devices/bulk-update', json={'device_ids': [device.id], 'is_monitored': False}, headers=_hdr(client))
        assert r.status_code == 200
        assert db.session.get(Device, device.id).is_monitored is False
        assert client.get('/api/devices/scan-status').get_json()['scan_in_progress'] in (True, False)

    @pytest.mark.parametrize('fail_second_device', [False, True])
    def test_manual_scan_events_and_transaction(self, app, client, db_session, monkeypatch, fail_second_device):
        from services.query_cache import invalidate_device_cache

        scanner = app._scanner
        scanning = Event()
        finish_scan = Event()
        worker = None
        old_ip, new_ip, second_ip = '192.168.1.21', '192.168.1.22', '192.168.1.23'
        mac = '00:11:22:33:44:21'
        existing = Device(ip_address=old_ip, mac_address=mac, hostname='known', vendor='test', device_type='computer')
        db_session.add(existing)
        db_session.commit()
        invalidate_device_cache()
        cached = client.get('/api/devices').get_json()['devices']
        assert any(d['ip_address'] == old_ip for d in cached)
        notifications = []

        def fake_sweep(network_range):
            nonlocal worker
            worker = current_thread()
            scanning.set()
            assert finish_scan.wait(5)
            return [{'ip': new_ip, 'mac': mac}, {'ip': second_ip, 'hostname': 'new'}]

        def fake_identity(ip, mac):
            if fail_second_device and ip == second_ip:
                raise RuntimeError('second device failed')
            return {'hostname': None, 'services': []}

        monkeypatch.setattr(scanner, 'get_arp_table', list)
        monkeypatch.setattr(scanner, 'nmap_scan', fake_sweep)
        monkeypatch.setattr(scanner, 'enrich_identity', fake_identity)
        monkeypatch.setattr(scanner, '_notify_scan_results', notifications.append)
        socket = app.socketio.test_client(app)
        try:
            response = client.post('/api/devices/scan-now', json={}, headers=_hdr(client))
            assert response.status_code == 200
            accepted = response.get_json()
            scan_id = accepted['scan_id']
            assert accepted['scan']['scan_id'] == scan_id
            assert scanning.wait(5)
            running = client.get('/api/devices/scan-status').get_json()
            assert running['scan_in_progress'] is True
            assert running['scan']['scan_id'] == scan_id
            assert running['scan']['source'] == 'manual'
            assert running['scan']['status'] == 'running'
            assert running['scan']['phase'] == 'sweep'
            assert running['scan']['devices_processed'] is None
            assert running['scan']['started_at'].endswith('Z')
            assert running['scan']['updated_at'].endswith('Z')
            assert running['scan']['phase_started_at'].endswith('Z')
            assert running['scan']['finished_at'] is None
            assert running['recent_runs'] == []
            busy = client.post('/api/devices/scan-now', json={}, headers=_hdr(client))
            assert busy.status_code == 409
            assert busy.get_json()['scan']['scan_id'] == scan_id
            assert scanner.scan_network() is False
        finally:
            finish_scan.set()
            if worker is not None:
                worker.join(5)
            received = socket.get_received()
            socket.disconnect()

        final = client.get('/api/devices/scan-status').get_json()
        assert final['scan_in_progress'] is False
        assert final['scan']['scan_id'] == scan_id
        assert final['scan']['phase'] == 'done'
        assert final['scan']['finished_at'].endswith('Z')
        assert final['scan']['duration_seconds'] == pytest.approx(sum(final['scan']['phase_seconds'].values()), abs=0.006)
        assert 'sweep' in final['scan']['phase_seconds']
        assert final['recent_runs'] == [final['scan']]
        assert final['typical_duration'] is None
        assert final['last_success'] == (None if fail_second_device else final['scan'])
        assert DiscoveryRun.query.count() == 1
        assert client.get('/api/devices/scan-status').get_json()['scan'] == final['scan']
        monkeypatch.setattr(app, '_scanner', SimpleNamespace(is_scanning=False, scan_status=lambda: None))
        after_restart = client.get('/api/devices/scan-status').get_json()
        assert after_restart['scan'] == final['scan']
        assert after_restart['last_success'] == final['last_success']
        started = [e['args'][0] for e in received if e['name'] == 'scan_started']
        assert [e['scan']['scan_id'] for e in started] == [scan_id]
        completed = [e['args'][0] for e in received if e['name'] == 'scan_completed']
        errors = [e['args'][0] for e in received if e['name'] == 'scan_error']
        db_session.expire_all()
        if fail_second_device:
            assert len(errors) == 1 and not completed and not notifications
            assert final['scan']['status'] == 'failed'
            assert errors[0]['scan'] == final['scan']
            assert existing.ip_address == old_ip
            assert DeviceIpHistory.query.count() == 0
            assert not Device.query.filter_by(ip_address=second_ip).first()
        else:
            assert not errors and len(completed) == 1
            assert final['scan']['status'] == 'completed'
            assert final['scan']['devices_found'] == final['scan']['devices_processed'] == 2
            assert final['scan']['new_devices'] == 1
            assert completed[0]['scan'] == final['scan']
            assert completed[0]['devices_found'] == 2 and notifications == [2]
            assert existing.ip_address == new_ip
            assert DeviceIpHistory.query.one().old_ip_address == old_ip
            assert Device.query.filter_by(ip_address=second_ip).one().hostname == 'new'
            fresh = client.get('/api/devices').get_json()['devices']
            assert {new_ip, second_ip} <= {d['ip_address'] for d in fresh}


class TestMonitoring:

    def test_overview_has_actionable_groups_and_recent_activity(self, client, device):
        response = client.get('/api/monitoring/overview')
        assert response.status_code == 200
        body = response.get_json()
        assert datetime.fromisoformat(body['as_of']) - datetime.fromisoformat(body['since']) == timedelta(days=1)
        assert body['capped'] is False
        assert body['issue_count'] == body['open_alerts'] == 1
        assert body['connectivity'] is None
        issue = body['issues'][0]
        assert issue['device_id'] == device.id and issue['alert_type'] == 'device_down'
        assert issue['count'] == issue['recent_count'] == 1
        assert body['changes']['problems']['count'] == 1
        assert body['changes']['problems']['items'][0]['alert_id'] == issue['alert_id']
        assert body['changes']['recoveries'] == body['changes']['devices'] == {'count': 0, 'items': []}

    def test_overview_normalizes_offsets_and_caps_old_windows(self, client, db_session):
        cutoff = datetime.now(timezone.utc) - timedelta(hours=2)
        local = cutoff.astimezone(timezone(timedelta(hours=-8))).isoformat()
        body = client.get('/api/monitoring/overview', query_string={'since': local}).get_json()
        assert body['since'] == cutoff.isoformat().replace('+00:00', 'Z')
        assert body['capped'] is False

        older = (cutoff - timedelta(days=31)).isoformat()
        body = client.get('/api/monitoring/overview', query_string={'since': older}).get_json()
        assert body['capped'] is True
        assert datetime.fromisoformat(body['as_of']) - datetime.fromisoformat(body['since']) == timedelta(days=30)

    @pytest.mark.parametrize('since', ['yesterday', '', '2026-01-01T00:00:00', '2999-12-01T01:00:00Z'])
    def test_overview_refuses_invalid_or_future_timestamps(self, client, since):
        assert client.get('/api/monitoring/overview', query_string={'since': since}).status_code == 400

    def test_data_summary_bandwidth(self, client, device):
        body = client.get(f'/api/monitoring/data?device_id={device.id}&hours=24&limit=500').get_json()
        assert len(body['monitoring_data']) == 5 and body['pagination']['per_page'] == 500
        summary = client.get('/api/monitoring/summary').get_json()
        assert summary['monitored_devices'] == 1 and summary['devices_up'] == 1 and summary['active_alerts'] == 1
        for path in ('/api/monitoring/bandwidth/summary', '/api/monitoring/bandwidth/timeline', '/api/monitoring/bandwidth/devices'):
            assert client.get(path).status_code == 200, path

    def test_alert_lifecycle(self, client, device):
        alert = Alert.query.first()
        listing = client.get('/api/monitoring/alerts').get_json()
        assert listing['pagination']['total'] == 1 and listing['alerts'][0]['title'] == 'Device offline'
        assert client.post(f'/api/monitoring/alerts/{alert.id}/acknowledge', json={}, headers=_hdr(client)).status_code == 200
        assert client.get('/api/monitoring/alerts?status=acknowledged').get_json()['pagination']['total'] == 1
        assert client.post(f'/api/monitoring/alerts/{alert.id}/resolve', json={}, headers=_hdr(client)).status_code == 200
        assert client.get('/api/monitoring/alerts').get_json()['pagination']['total'] == 0
        assert client.delete(f'/api/monitoring/alerts/{alert.id}', headers=_hdr(client)).status_code == 200

    def test_bulk_alert_routes(self, client, device):
        ids = [Alert.query.first().id]
        assert client.post('/api/monitoring/alerts/bulk-acknowledge', json={'alert_ids': ids}, headers=_hdr(client)).status_code == 200
        assert client.post('/api/monitoring/alerts/bulk-resolve', json={'alert_ids': ids}, headers=_hdr(client)).status_code == 200
        assert client.post('/api/monitoring/alerts/acknowledge-all', json={}, headers=_hdr(client)).status_code == 200
        r = client.delete('/api/monitoring/alerts/bulk-delete', json={'resolved': True}, headers=_hdr(client))
        assert r.status_code == 200
        assert client.delete('/api/monitoring/alerts/delete-all', json={'confirm': True}, headers=_hdr(client)).status_code == 200

    def test_suppression_rules_crud(self, client, device):
        r = client.post('/api/monitoring/alerts/suppressions', json={'name': 'Night', 'enabled': True, 'daily_start_hour': 22, 'daily_end_hour': 6}, headers=_hdr(client))
        assert r.status_code in (200, 201), r.get_json()
        rules = client.get('/api/monitoring/alerts/suppressions').get_json()['suppressions']
        assert any(x['name'] == 'Night' for x in rules)
        rule_id = next(x['id'] for x in rules if x['name'] == 'Night')
        assert client.put(f'/api/monitoring/alerts/suppressions/{rule_id}', json={'enabled': False}, headers=_hdr(client)).status_code == 200
        assert client.delete(f'/api/monitoring/alerts/suppressions/{rule_id}', headers=_hdr(client)).status_code == 200

    def test_wan_status(self, client, app):
        body = client.get('/api/monitoring/wan?hours=6').get_json()
        assert body['hours'] == 6 and 'gateway' in body and 'internet' in body

    def test_service_checks_get_is_read_only_and_put_validates_settings(self, client, app, db_session, monkeypatch):
        from monitoring import service_checks

        def unexpected_probe(*args):
            pytest.fail('A settings request attempted a network service check')

        monkeypatch.setattr(service_checks, 'check_dns', unexpected_probe)
        monkeypatch.setattr(service_checks, 'check_http', unexpected_probe)
        path = '/api/monitoring/service-checks'
        initial = client.get(path).get_json()
        legacy = {
            'dns_name': 'example.com', 'http_url': '', 'http_problem': None,
            'checks': {'dns': None, 'http': None}, 'check_interval': 120,
        }
        assert {key: initial[key] for key in legacy} == legacy
        assert [row['id'] for row in initial['monitors']] == ['legacy-dns', 'legacy-http']
        wan = client.get('/api/monitoring/wan').get_json()['service_checks']
        assert {key: wan[key] for key in legacy} == legacy
        assert [row['status'] for row in wan['monitors']] == ['pending', 'disabled']
        assert client.put(path, json={'dns_name': 'new.example.com'}).status_code == 403

        headers = _hdr(client)
        r = client.put(path, json={'http_url': 'http://127.0.0.1', 'dns_name': 'new.example.com'}, headers=headers)
        assert r.status_code == 400
        assert r.get_json()['details']['field'] == 'http_url'
        assert client.get(path).get_json() == initial
        assert client.put(path, json={'dns_name': 'not a hostname'}, headers=headers).status_code == 400

        settings = {'dns_name': 'New.Example.com.', 'http_url': 'http://192.168.1.2:8080/health'}
        r = client.put(path, json=settings, headers=headers)
        assert r.status_code == 200, r.get_json()
        saved = r.get_json()
        assert {key: saved[key] for key in legacy} == {
            **legacy, 'dns_name': 'new.example.com', 'http_url': settings['http_url'],
        }
        assert client.get(path).get_json() == saved
        for key, expected in ((service_checks.DNS_KEY, 'new.example.com'), (service_checks.HTTP_KEY, settings['http_url'])):
            history = client.get('/api/config-management/history', query_string={'key': key}).get_json()['history']
            assert history[0]['new_value'] == expected

        r = client.put('/api/config/service_check_http_url', json={'value': 'http://8.8.8.8/'}, headers=headers)
        assert r.status_code == 400
        assert client.put(path, json={'http_url': ''}, headers=headers).get_json()['http_url'] == ''

    def test_named_service_settings_validate_and_keep_stable_ids(self, client, db_session):
        path = '/api/monitoring/service-checks'
        headers = _hdr(client)
        dns = {'name': 'Printer resolver', 'kind': 'dns', 'target': 'Printer.Example.com.', 'enabled': True}
        http = {'name': 'Media health', 'kind': 'http', 'target': 'http://192.168.1.5/health', 'enabled': False}

        def save(rows):
            return client.put(path, json={'monitors': rows}, headers=headers, environ_base={'REMOTE_ADDR': '192.168.1.51'})

        assert save([dns] * 7).get_json()['details']['field'] == 'monitors'
        unsafe = save([dns, {**http, 'target': 'http://8.8.8.8/'}])
        assert unsafe.status_code == 400 and unsafe.get_json()['details']['field'] == 'monitors.1.target'
        assert save([{**dns, 'id': 'legacy-dns'}]).get_json()['details']['field'] == 'monitors.0.id'
        assert len(client.get(path).get_json()['monitors']) == 2
        response = save([dns, http])
        assert response.status_code == 200, response.get_json()
        monitors = response.get_json()['monitors'][2:]
        assert monitors[0]['target'] == 'printer.example.com'
        assert [row['status'] for row in monitors] == ['pending', 'disabled']
        assert monitors[0]['history']['availability_pct'] is None

        selected = save([{**dns, 'name': 'Office resolver', 'id': monitors[0]['id']}]).get_json()['monitors']
        assert len(selected) == 3
        assert selected[2]['id'] == monitors[0]['id'] and selected[2]['name'] == 'Office resolver'
        assert len(save([]).get_json()['monitors']) == 2


class TestConnectionEvidence:
    def test_timeline_and_csv_share_sample_evidence(self, client, db_session):
        from models import ServiceCheckSample, ServiceCheckTarget, WanCheck

        now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)

        def at(minutes_ago):
            return now - timedelta(minutes=minutes_ago)

        db_session.add_all([
            WanCheck(timestamp=at(15), gateway_ip='192.168.1.1', gateway_up=True, gateway_rtt_ms=1,
                     target='1.1.1.1', internet_up=False),
            WanCheck(timestamp=at(14), gateway_ip='192.168.1.1', gateway_up=True, gateway_rtt_ms=2,
                     target='1.1.1.1', internet_up=False),
            WanCheck(timestamp=at(13), gateway_ip='192.168.1.1', gateway_up=True, gateway_rtt_ms=3,
                     target='1.1.1.1', internet_up=True, target_rtt_ms=19),
            WanCheck(timestamp=at(9), target='1.1.1.1', internet_up=False),
            WanCheck(timestamp=at(3), gateway_ip='192.168.1.1', gateway_up=False,
                     target='1.1.1.1', internet_up=True, target_rtt_ms=22),
        ])
        resolver = ServiceCheckTarget(monitor_id='dns', revision='1', kind='dns', name='Resolver', target='example.com')
        web = ServiceCheckTarget(monitor_id='http', revision='1', kind='http', name='=Archive',
                                 target='http://192.168.1.2/path?private-token=1', active=False)
        db_session.add_all([resolver, web])
        db_session.flush()
        for target, minutes, up, failures, transition in [
            (resolver, 16, False, 1, None), (resolver, 14, False, 2, 'outage'),
            (resolver, 12, True, 0, 'recovery'), (web, 5, True, 0, None),
        ]:
            db_session.add(ServiceCheckSample(target_id=target.id, timestamp=at(minutes), up=up,
                                              detail='mocked', response_ms=25, consecutive_failures=failures,
                                              transition=transition))
        db_session.commit()

        query = {'hours': 1, 'through': now.isoformat() + 'Z'}
        response = client.get('/api/monitoring/incidents', query_string=query)
        assert response.status_code == 200
        report = response.get_json()
        assert report['incident_count'] == 4
        assert report['probes']['external'] == {
            'samples': 5, 'misses': 3, 'loss_pct': 60, 'avg_response_ms': 20.5, 'peak_response_ms': 22,
        }
        assert report['probes']['gateway']['samples'] == 4
        later, first = [row for row in report['incidents'] if row['kind'] == 'external']
        assert first == {
            'kind': 'external', 'name': '1.1.1.1', 'first': at(15).isoformat() + 'Z', 'last': at(14).isoformat() + 'Z',
            'next_reply': at(13).isoformat() + 'Z', 'misses': 2, 'companion_checks': 2, 'companion_replies': 2,
            'confirmed': False,
        }
        assert later['companion_checks'] == 0 and later['next_reply'] is None
        dns, = [row for row in report['incidents'] if row['kind'] == 'dns']
        assert dns['confirmed'] and dns['next_reply'] == at(12).isoformat() + 'Z'

        download = client.get('/api/monitoring/incidents.csv', query_string=query)
        assert download.status_code == 200 and download.mimetype == 'text/csv'
        assert download.headers['Content-Disposition'].startswith('attachment;')
        content = download.get_data(as_text=True)
        samples = list(csv.DictReader(io.StringIO(content)))
        assert len(samples) == sum(value['samples'] for value in report['probes'].values())
        assert [row['timestamp_utc'] for row in samples] == sorted(row['timestamp_utc'] for row in samples)
        assert {row['service_transition'] for row in samples if row['probe'] == 'dns'} == {'', 'outage', 'recovery'}
        assert "'=Archive" in content and 'private-token' not in content

    def test_absent_history_and_invalid_window(self, client, db_session):
        path = '/api/monitoring/incidents'
        empty = client.get(path).get_json()
        assert empty['incidents'] == []
        assert empty['probes']['external']['samples'] == 0 and empty['probes']['external']['loss_pct'] is None
        assert client.get(path, query_string={'through': '2020-01-01T00:00:00'}).status_code == 400

    def test_selected_alert_and_export_share_corroborated_evidence(self, client, db_session, device):
        from models import ServiceCheckSample, ServiceCheckTarget, WanCheck

        start = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0) - timedelta(hours=1)
        end = start + timedelta(minutes=10)
        alert = Alert(device_id=device.id, alert_type='wan_down', severity='critical',
                      message='Private incident notes', created_at=start, resolved=True, resolved_at=end)
        private_service = ServiceCheckTarget(monitor_id='one', revision='1', kind='http', name='Private NAS',
                                             target='http://192.168.1.20/health?secret=test')
        db_session.add_all([alert, private_service])
        db_session.flush()
        db_session.add(ServiceCheckSample(target_id=private_service.id, timestamp=start, up=True,
                                          detail='HTTP 200', response_ms=12, consecutive_failures=0))
        for offset, second, gateway_up in [(-20, None, False), (-5, None, True),
                                          (-1, True, True), (0, False, True), (26, False, True)]:
            db_session.add(WanCheck(timestamp=start + timedelta(minutes=offset), gateway_ip=device.ip_address,
                                    gateway_up=gateway_up, target='1.1.1.1', internet_up=False,
                                    secondary_target='9.9.9.9' if second is not None else None,
                                    secondary_up=second, secondary_rtt_ms=11 if second else None))
        db_session.commit()

        path = '/api/monitoring/incidents'
        report = client.get(path, query_string={'incident': alert.id}).get_json()
        assert report['incident'] == {
            'id': alert.id, 'type': 'wan_down', 'started_at': start.isoformat() + 'Z',
            'ended_at': end.isoformat() + 'Z', 'status': 'resolved',
        }
        assert report['since'] == (start - timedelta(minutes=15)).isoformat() + 'Z'
        assert report['through'] == (end + timedelta(minutes=15)).isoformat() + 'Z'
        assert report['probes']['secondary']['samples'] == 2
        assert report['corroboration'] == {
            'both_missed': 1, 'both_missed_gateway_replied': 1, 'secondary_replied': 1, 'primary_misses_unchecked': 1,
        }
        assert report['primary_gaps'] == 1
        summary = report['support_summary']
        assert '9.9.9.9' in summary and 'Checks with both external targets missed — 1' in summary
        assert 'Private' not in summary and 'secret' not in summary and device.ip_address not in summary
        csv_response = client.get(path + '.csv', query_string={'incident': alert.id, 'through': report['through']})
        rows = list(csv.DictReader(io.StringIO(csv_response.get_data(as_text=True))))
        assert len(rows) == sum(stats['samples'] for stats in report['probes'].values())
        assert {row['result'] for row in rows if row['probe'] == 'secondary'} == {'reply', 'missed'}
        assert client.get(path, query_string={'incident': '0'}).status_code == 400
        unrelated = Alert.query.filter_by(alert_type='device_down').first()
        assert client.get(path, query_string={'incident': unrelated.id}).status_code == 404


class TestConfig:

    def test_read_routes(self, client, db_session):
        cfg = client.get('/api/config').get_json()
        assert 'runtime_config' in cfg and 'database_config' in cfg
        net = client.get('/api/config/network').get_json()
        assert {'network_range', 'ping_interval', 'scan_interval', 'wan_check_target'} <= set(net)
        alerts = client.get('/api/config/alerts').get_json()
        assert 'discord_webhook_url' in alerts
        assert 'history' in client.get('/api/config-management/history').get_json()

    def test_write_routes_validate_and_record_history(self, client, app, db_session):
        assert client.put('/api/config/dashboard_title', json={'value': 'Lab'}, headers=_hdr(client)).status_code == 200
        r = client.put('/api/config/network', json={'ping_interval': 900, 'wan_check_interval': 120}, headers=_hdr(client))
        assert r.status_code == 200, r.get_json()
        assert client.put('/api/config/network', json={'ping_interval': 1}, headers=_hdr(client)).status_code == 400
        assert client.put('/api/config/alerts', json={'discord_webhook_url': 'http://not-discord/x'}, headers=_hdr(client)).status_code == 400
        with app.app_context():
            assert Configuration.get_value('ping_interval') == '900'
        assert client.get('/api/config-management/history').get_json()['total'] >= 2

    def test_channel_tests_need_configuration(self, client, db_session):
        for channel in ('email', 'webhook', 'discord'):
            r = client.post(f'/api/config/test/{channel}', json={}, headers=_hdr(client))
            assert r.status_code == 400, channel


class TestSecurity:

    @pytest.mark.parametrize('path', ['/api/security/summary', '/api/security/alerts', '/api/security/network-overview',
                                      '/api/security/risk-assessment', '/api/security/scan-progress'])
    def test_read_routes(self, client, device, path):
        r = client.get(path)
        assert r.status_code == 200, (path, r.get_json())
        assert r.get_json().get('success', True) is True

    def test_device_ports(self, client, device):
        body = client.get(f'/api/security/device/{device.id}/ports?hours=720').get_json()
        assert body['device_id'] == device.id and 'open_ports' in body


class TestSystemAnalyticsPerformance:

    def test_system_info(self, client):
        body = client.get('/api/system/info').get_json()
        assert body['success'] and body['version']['version'].startswith('2.')

    def test_system_health_reports_threads(self, client):
        r = client.get('/api/system/health')
        assert r.status_code in (200, 503)      # 503 under TESTING: monitoring threads are not started
        assert 'threads' in r.get_json()

    @pytest.mark.parametrize('path,key', [
        ('/api/analytics/network-health-score', 'health_score'),
        ('/api/analytics/device-insights', 'most_reliable'),
        ('/api/analytics/usage-patterns', 'hourly_patterns'),
        ('/api/analytics/network-trends', 'trend_data'),
        ('/api/analytics/topology/visualization', 'visualization'),
    ])
    def test_analytics_routes(self, client, device, path, key):
        body = client.get(path).get_json()
        assert key in body, (path, sorted(body))

    def test_wan_latency_tracks_misses_and_only_times_replies_to_the_same_target(self, client, db_session, monkeypatch):
        now = datetime(2026, 11, 30, 12, 7)
        bucket = now.replace(hour=11, minute=30)

        class FixedClock(datetime):
            @classmethod
            def now(cls, tz=None):
                return now.replace(tzinfo=tz)

        monkeypatch.setattr('api.analytics.datetime', FixedClock)
        db_session.add_all([
            WanCheck(timestamp=now - timedelta(hours=25), gateway_ip='192.168.1.99', target='8.8.8.8'),
            WanCheck(timestamp=now - timedelta(hours=20), gateway_ip='192.168.1.2', target='8.8.8.8'),
            WanCheck(timestamp=bucket - timedelta(minutes=1), target='1.1.1.1', secondary_target='9.9.9.9',
                     secondary_up=True, secondary_rtt_ms=400),
            WanCheck(timestamp=bucket, target='1.1.1.1', internet_up=True, target_rtt_ms=11),
            WanCheck(timestamp=bucket + timedelta(seconds=1), target='1.1.1.1', internet_up=True, target_rtt_ms=17),
            WanCheck(timestamp=bucket + timedelta(seconds=2), target='1.1.1.1', secondary_target='9.9.9.9',
                     secondary_up=True, secondary_rtt_ms=500),
            WanCheck(timestamp=bucket + timedelta(seconds=30), gateway_ip='192.168.1.1', gateway_rtt_ms=600),
            WanCheck(timestamp=now - timedelta(seconds=1)),
        ])
        db_session.add_all(WanCheck(timestamp=bucket + timedelta(seconds=i), gateway_ip='192.168.1.1',
                                   gateway_up=True, gateway_rtt_ms=i if i < 20 else 200) for i in range(1, 21))
        db_session.commit()

        response = client.get('/api/analytics/wan-latency')
        assert response.status_code == 200
        data = response.get_json()
        assert (data['hours'], data['bucket_minutes']) == (24, 15)
        assert data['since'] == '2026-11-29T12:07:00Z' and data['through'] == '2026-11-30T12:07:00Z'
        for key, target in [('gateway', '192.168.1.1'), ('external', '1.1.1.1')]:
            lane = data[key]
            assert lane['target'] == target and lane['excluded_samples'] == 1
            assert len(lane['buckets']) == 97
            assert lane['buckets'][0] == {
                'at': '2026-11-29T12:00:00Z', 'samples': 0, 'misses': 0,
                'median_ms': None, 'p95_ms': None, 'peak_ms': None,
            }
        gateway_buckets = {sample['at']: sample for sample in data['gateway']['buckets']}
        external_buckets = {sample['at']: sample for sample in data['external']['buckets']}
        at = '2026-11-30T11:30:00Z'
        assert gateway_buckets[at] == {
            'at': at, 'samples': 21, 'misses': 1, 'median_ms': 10.5, 'p95_ms': 19, 'peak_ms': 200,
        }
        assert external_buckets[at] == {
            'at': at, 'samples': 3, 'misses': 1, 'median_ms': 14, 'p95_ms': 17, 'peak_ms': 17,
        }
        assert external_buckets['2026-11-30T11:15:00Z'] == {
            'at': '2026-11-30T11:15:00Z', 'samples': 1, 'misses': 1,
            'median_ms': None, 'p95_ms': None, 'peak_ms': None,
        }

        week = client.get('/api/analytics/wan-latency?hours=168').get_json()
        assert (week['hours'], week['bucket_minutes']) == (168, 60)
        assert len(week['gateway']['buckets']) == 169
        assert week['gateway']['excluded_samples'] == 2
        assert next(row for row in week['external']['buckets'] if row['at'] == '2026-11-30T11:00:00Z')['misses'] == 2

    def test_wan_latency_without_observations(self, client, db_session):
        data = client.get('/api/analytics/wan-latency').get_json()
        for lane in (data['gateway'], data['external']):
            assert lane['target'] is None and lane['excluded_samples'] == 0
            assert lane['buckets'] and all(row['samples'] == row['misses'] == 0 for row in lane['buckets'])
            assert all(row['median_ms'] is None for row in lane['buckets'])

    @pytest.mark.parametrize('hours', ['bad', '1', '720'])
    def test_wan_latency_rejects_unsupported_window(self, client, hours):
        response = client.get(f'/api/analytics/wan-latency?hours={hours}')
        assert response.status_code == 400
        assert response.get_json()['details']['field'] == 'hours'

    def test_device_ping_history_covers_full_window_and_pins_csv(self, client, db_session, monkeypatch):
        device = Device(ip_address='192.168.1.21', hostname='router')
        db_session.add(device)
        db_session.flush()
        now = datetime(2025, 5, 8, 12, 7)
        cutoff = now - timedelta(days=7)

        class FixedClock(datetime):
            @classmethod
            def now(cls, tz=None):
                return now.replace(tzinfo=tz)

        monkeypatch.setattr('api.performance.datetime', FixedClock)
        monkeypatch.setattr('api.devices.datetime', FixedClock)
        db_session.add_all(
            MonitoringData(device_id=device.id, timestamp=cutoff + timedelta(minutes=10 * index), response_time=0.24)
            for index in range(600)
        )
        db_session.add_all([
            MonitoringData(device_id=device.id, timestamp=cutoff - timedelta(microseconds=1), response_time=100),
            MonitoringData(device_id=device.id, timestamp=now - timedelta(hours=2), response_time=None),
            MonitoringData(device_id=device.id, timestamp=now - timedelta(minutes=1), response_time=0.18),
            MonitoringData(device_id=device.id, timestamp=now, response_time=0.48),
            MonitoringData(device_id=device.id, timestamp=now + timedelta(microseconds=1), response_time=100),
        ])
        db_session.commit()

        response = client.get(f'/api/performance/device/{device.id}/ping-history?hours=168')
        assert response.status_code == 200
        report = response.get_json()
        assert (report['hours'], report['bucket_minutes'], len(report['buckets'])) == (168, 60, 169)
        assert report['since'] == '2025-05-01T12:07:00Z' and report['through'] == '2025-05-08T12:07:00Z'
        assert report['summary'] == {'samples': 603, 'misses': 1, 'median_ms': 0.24, 'p95_ms': 0.24, 'peak_ms': 0.48}
        assert report['buckets'][0]['samples'] == 6
        assert report['buckets'][-3] == {
            'at': '2025-05-08T10:00:00Z', 'samples': 1, 'misses': 1,
            'median_ms': None, 'p95_ms': None, 'peak_ms': None,
        }
        assert report['buckets'][-2] == {
            'at': '2025-05-08T11:00:00Z', 'samples': 0, 'misses': 0,
            'median_ms': None, 'p95_ms': None, 'peak_ms': None,
        }
        assert report['buckets'][-1] == {
            'at': '2025-05-08T12:00:00Z', 'samples': 2, 'misses': 0, 'median_ms': 0.33, 'p95_ms': 0.48, 'peak_ms': 0.48,
        }

        path = f'/api/devices/{device.id}/history.csv'
        export = client.get(path, query_string={'hours': 168, 'through': report['through']})
        assert export.status_code == 200
        assert export.headers['Content-Disposition'].endswith('_168h.csv"')
        rows = list(csv.DictReader(io.StringIO(export.get_data(as_text=True))))
        assert len(rows) == report['summary']['samples']
        assert sum(row['success'] == '0' for row in rows) == report['summary']['misses']
        assert rows[0]['timestamp_utc'] + 'Z' == report['since']
        assert rows[-1]['timestamp_utc'] + 'Z' == report['through']
        limited = client.get(path, query_string={'hours': 168, 'through': report['through'], 'limit': 2})
        assert limited.headers['X-Row-Count'] == '2'
        legacy = client.get(path, query_string={'days': 8, 'limit': 1})
        assert legacy.headers['Content-Disposition'].endswith('_8d.csv"')
        assert legacy.headers['X-Row-Count'] == '1'

    def test_device_ping_history_windows_and_empty_state(self, client, db_session):
        device = Device(ip_address='192.168.1.21')
        db_session.add(device)
        db_session.commit()
        path = f'/api/performance/device/{device.id}/ping-history'
        assert client.get(path).get_json()['hours'] == 24
        for hours, minutes in [(1, 10), (6, 15), (24, 15), (168, 60), (720, 360)]:
            report = client.get(path, query_string={'hours': hours}).get_json()
            assert (report['hours'], report['bucket_minutes']) == (hours, minutes)
            starts = [datetime.fromisoformat(point['at']) for point in report['buckets']]
            assert all(current - previous == timedelta(minutes=minutes) for previous, current in zip(starts, starts[1:]))
            assert all(point['samples'] == point['misses'] == 0 and point['median_ms'] is None
                       for point in report['buckets'])
        assert client.get(path + '?hours=48').status_code == 400
        assert client.get('/api/performance/device/999999/ping-history').status_code == 404

    @pytest.mark.parametrize('query,field', [
        ({'hours': 999}, 'hours'),
        ({'through': '2025-05-08T12:07:00Z'}, 'hours'),
        ({'hours': 24, 'through': '2025-05-08T12:07:00'}, 'through'),
        ({'hours': 24, 'through': '9999-12-31T23:59:59Z'}, 'through'),
        ({'hours': 24, 'through': '0001-01-01T00:00:00Z'}, 'through'),
    ])
    def test_device_ping_history_csv_validates_window(self, client, device, query, field):
        response = client.get(f'/api/devices/{device.id}/history.csv', query_string=query)
        assert response.status_code == 400
        assert response.get_json()['details']['field'] == field

    def test_performance_routes(self, client, device):
        assert 'window' in client.get(f'/api/performance/device/{device.id}').get_json()
        assert 'timeline' in client.get(f'/api/performance/device/{device.id}/timeline?granularity=day').get_json()

    def test_notification_history_and_docs(self, client):
        assert 'notifications' in client.get('/api/notifications/history').get_json()
        assert client.get('/api/openapi.json').get_json()['openapi'].startswith('3.')
        assert client.get('/api/docs/').status_code == 200


class TestDeviceControl:

    def test_targets_must_be_private(self, client, device):
        for path in ('/api/device-control/traceroute', '/api/device-control/port-scan', '/api/device-control/discover-info'):
            assert client.post(path, json={'ip_address': '8.8.8.8'}, headers=_hdr(client)).status_code == 400, path

    def test_wake_on_lan_needs_a_mac(self, client, device):
        r = client.post('/api/device-control/wake-on-lan', json={}, headers=_hdr(client))
        assert r.status_code == 400


class TestCrossCutting:

    def test_unsafe_methods_require_csrf(self, client, device):
        assert client.post(f'/api/devices/{device.id}/ping', json={}).status_code == 403
        assert client.put('/api/config/dashboard_title', json={'value': 'x'}).status_code == 403
        assert client.delete(f'/api/devices/{device.id}').status_code == 403

    def test_api_errors_are_json(self, client):
        r = client.get('/api/devices/999999')
        assert r.status_code == 404 and r.is_json

    def test_strict_tier_limits_untrusted_clients(self, client, device):
        codes = [client.post(f'/api/devices/{device.id}/ping', json={}, headers=_hdr(client),
                             environ_base={'REMOTE_ADDR': '10.77.77.77'}).status_code for _ in range(12)]
        assert 429 in codes
