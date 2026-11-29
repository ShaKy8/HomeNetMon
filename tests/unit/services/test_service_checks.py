from threading import Event
from unittest.mock import Mock

import dns.exception
import pytest

from core.host_policy import lan_service_url_problem
from models import Configuration, seed_default_configuration
from monitoring import service_checks, wan_monitor


@pytest.mark.parametrize('url', [
    'ftp://192.168.1.2/', 'http://printer.lan/', 'http://2130706433/',
    'http://127.0.0.1/', 'http://169.254.169.254/', 'http://192.168.2.1/',
    'http://192.168.1.0/', 'http://192.168.1.255/', 'http://8.8.8.8/',
    'http://user:pass@192.168.1.2/', 'http://192.168.1.2:0/', 'http://192.168.1.2:/',
    'http://192.168.1.2:70000/', 'http://[fd00::1]/', 'http://192.168.1.2/#fragment',
    'http://192.168.1.2/\r\nHost:other', 'http://192.168.1.2\\@8.8.8.8/',
])
def test_http_target_restrictions(url):
    assert lan_service_url_problem(url, '192.168.1.0/24')


def test_http_target_accepts_private_hosts_in_the_configured_subnet():
    assert lan_service_url_problem('https://192.168.1.2:8443/health', '192.168.1.0/24') is None
    assert lan_service_url_problem('http://192.168.1.2/', '192.168.1.2/31') is None
    assert lan_service_url_problem('http://100.64.0.1/', '100.64.0.0/24')
    assert lan_service_url_problem('http://8.8.8.8/', '8.8.8.0/24')
    assert lan_service_url_problem('https://192.168.1.2/', 'invalid')


def test_dns_queries_system_resolver_with_bounded_lifetime(monkeypatch):
    resolve = Mock()
    monkeypatch.setattr(service_checks.dns.resolver, 'resolve', resolve)
    assert service_checks.check_dns('example.com') == (True, 'Resolved an IPv4 address')
    resolve.assert_called_once_with('example.com', 'A', lifetime=service_checks.CHECK_TIMEOUT, search=False)
    resolve.side_effect = dns.exception.Timeout
    assert service_checks.check_dns('example.com') == (False, 'DNS query timed out')


def test_http_one_read_only_get_and_no_redirect(monkeypatch):
    connection = Mock()
    connection.sock.recv.side_effect = [b'HTTP/1.1 302', b' Found\r\nLocation: http://127.0.0.1/\r\n']
    factory = Mock(return_value=connection)
    monkeypatch.setattr(service_checks.http.client, 'HTTPConnection', factory)

    assert service_checks.check_http('http://192.168.1.2:8080/health') == (False, 'HTTP 302')
    factory.assert_called_once_with('192.168.1.2', 8080, timeout=service_checks.CHECK_TIMEOUT)
    connection.connect.assert_called_once_with()
    connection.request.assert_called_once_with('GET', '/health', headers={'Connection': 'close', 'Host': '192.168.1.2:8080'})
    connection.close.assert_called_once_with()


def test_http_times_out_even_if_a_peer_keeps_sending_bytes(monkeypatch):
    connection = Mock()
    connection.sock.recv.return_value = b'H'
    monkeypatch.setattr(service_checks.http.client, 'HTTPConnection', Mock(return_value=connection))
    monkeypatch.setattr(service_checks.time, 'monotonic', Mock(side_effect=[0, 0, 1, 1.9, 2.0]))

    assert service_checks.check_http('http://192.168.1.2/') == (False, 'HTTP request timed out')
    assert connection.sock.recv.call_count == 2
    connection.close.assert_called_once_with()


def test_https_verifies_the_literal_address(monkeypatch):
    connection = Mock()
    monkeypatch.setattr(service_checks.http.client, 'HTTPConnection', Mock(return_value=connection))
    context = Mock()
    context.wrap_socket.return_value.recv.return_value = b'HTTP/1.1 204 No Content\r\n'
    monkeypatch.setattr(service_checks.ssl, 'create_default_context', Mock(return_value=context))
    original_socket = connection.sock

    assert service_checks.check_http('https://192.168.1.2/') == (True, 'HTTP 204')
    context.wrap_socket.assert_called_once_with(original_socket, server_hostname='192.168.1.2')


def test_results_follow_setting_versions_and_subnet(app, db_session, monkeypatch):
    checks = service_checks.ServiceChecks()
    dns_check = Mock(return_value=(True, 'Resolved'))
    http_check = Mock(return_value=(True, 'HTTP 200'))
    monkeypatch.setattr(service_checks, 'check_dns', dns_check)
    monkeypatch.setattr(service_checks, 'check_http', http_check)

    with app.app_context():
        Configuration.set_value(service_checks.HTTP_KEY, 'http://192.168.1.2/')
        checks.run(service_checks.read_settings(), Event())
        dns_check.assert_called_once_with('example.com')
        http_check.assert_called_once_with('http://192.168.1.2/')
        snapshot = checks.snapshot()['checks']
        assert snapshot['dns']['up'] and snapshot['http']['up']
        assert snapshot['dns']['checked_at'].endswith('Z')

        Configuration.set_value('network_range', '192.168.2.0/24')
        out_of_scope = checks.snapshot()
        assert out_of_scope['checks'] == {'dns': snapshot['dns'], 'http': None}
        assert 'inside the configured home subnet' in out_of_scope['http_problem']
        checks.run(service_checks.read_settings(), Event())
        assert http_check.call_count == 1
        Configuration.set_value(service_checks.DNS_KEY, 'different.example.com')
        assert checks.snapshot()['checks'] == {'dns': None, 'http': None}


def test_first_update_can_roll_back_to_seeded_defaults(app, db_session):
    with app.app_context():
        Configuration.set_value('network_range', '192.168.1.0/24')
        seed_default_configuration()
        service = app.configuration_service
        assert service.set_configuration(service_checks.DNS_KEY, 'different.example.com')[0]
        assert service.set_configuration(service_checks.HTTP_KEY, 'http://192.168.1.2/')[0]
        assert service.rollback_configuration(service_checks.DNS_KEY)[0]
        assert service.rollback_configuration(service_checks.HTTP_KEY)[0]
        assert Configuration.get_value(service_checks.DNS_KEY) == 'example.com'
        assert Configuration.get_value(service_checks.HTTP_KEY) == ''


def test_wan_worker_runs_service_checks_at_fixed_cadence(app, db_session, monkeypatch):
    now = 100
    monitor = wan_monitor.WanMonitor(app)
    monkeypatch.setattr(wan_monitor.time, 'monotonic', lambda: now)
    ping_times = []
    service_times = []
    monkeypatch.setattr(monitor, 'check_once', lambda: ping_times.append(now))
    monkeypatch.setattr(monitor, 'interval', lambda: 600)
    monkeypatch.setattr(monitor.service_checks, 'run', lambda settings, stop: service_times.append(now))
    emit = Mock()
    monkeypatch.setattr(app.socketio, 'emit', emit)

    def wait(seconds):
        nonlocal now
        now += seconds
        if now >= 100 + 3 * service_checks.CHECK_INTERVAL:
            monitor.stop()

    monkeypatch.setattr(monitor._stop_event, 'wait', wait)
    monitor.start_monitoring()
    assert ping_times == [100]
    assert service_times == [100, 220, 340]
    name, payload = emit.call_args.args
    assert name == 'wan_status'
    assert payload['service_checks']['check_interval'] == service_checks.CHECK_INTERVAL
