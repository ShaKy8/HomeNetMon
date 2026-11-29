from unittest.mock import patch

import pytest

from models import Configuration, Device
from monitoring.scanner import NetworkScanner


DISCOVERY_PROFILE = '-sn -T2 --max-rtt-timeout 2000ms --max-retries 1'


@pytest.fixture
def scanner(app, monkeypatch):
    with patch('monitoring.scanner.nmap.PortScanner'):
        instance = NetworkScanner(app)
    instance.nm.scan.return_value = {'scan': {}}
    monkeypatch.setattr(instance, 'STOP_GRACE', 0)
    return instance


def test_wide_sweep_passes_printer_and_configured_exclusions_to_nmap(scanner, db_session):
    db_session.add_all([
        Device(ip_address='192.0.2.12', device_type='printer'),
        Configuration(key='scan_excluded_ips', value=' 192.0.2.14, 198.51.100.1\n192.0.2.12, 2001:db8::1 '),
    ])
    db_session.commit()
    scanner.nm.scan.return_value = {'scan': {
        '192.0.2.12': {'status': {'state': 'up'}},
        '192.0.2.14': {'status': {'state': 'up'}},
        '192.0.2.22': {'status': {'state': 'up'}},
    }}

    devices = scanner.nmap_scan('192.0.2.8/24')

    scanner.nm.scan.assert_called_once_with(
        hosts='192.0.2.0/24',
        arguments=f'{DISCOVERY_PROFILE} --exclude 192.0.2.12,192.0.2.14',
    )
    assert [item['ip'] for item in devices] == ['192.0.2.22']


@pytest.mark.parametrize(('scope', 'configured', 'hosts', 'excludes'), [
    ('192.0.2.4/30', '192.0.2.5', '192.0.2.6', '192.0.2.5'),
    ('192.0.2.4/30', '198.51.100.2', '192.0.2.5 192.0.2.6', ''),
    ('192.0.2.4/31', '192.0.2.4', '192.0.2.5', '192.0.2.4'),
    ('192.0.2.4/32', '192.0.2.4', None, ''),
    ('192.0.2.4', '192.0.2.4', None, ''),
    ('192.0.2.4/30', '192.0.2.5\n192.0.2.6', None, ''),
])
def test_small_sweep_preserves_usable_host_scope(scanner, db_session, scope, configured, hosts, excludes):
    db_session.add(Configuration(key='scan_excluded_ips', value=configured))
    db_session.commit()

    assert scanner.nmap_scan(scope) == []

    if hosts is None:
        scanner.nm.scan.assert_not_called()
        assert not scanner._sweep_failed
    else:
        arguments = DISCOVERY_PROFILE + (f' --exclude {excludes}' if excludes else '')
        scanner.nm.scan.assert_called_once_with(hosts=hosts, arguments=arguments)


@pytest.mark.parametrize(('scope', 'configured'), [
    ('192.0.2.0/24 --exclude 0.0.0.0', ''),
    ('192.0.2.0/24', '192.0.2.14, --exclude 0.0.0.0'),
])
def test_invalid_sweep_input_does_not_dispatch(scanner, db_session, scope, configured):
    db_session.add(Configuration(key='scan_excluded_ips', value=configured))
    db_session.commit()

    assert scanner.nmap_scan(scope) == []

    scanner.nm.scan.assert_not_called()
    assert scanner._sweep_failed


def test_exclusion_lookup_failure_does_not_dispatch(scanner):
    with patch('monitoring.scanner.Configuration.get_value', side_effect=RuntimeError('unavailable')):
        assert scanner.nmap_scan('192.0.2.0/24') == []

    scanner.nm.scan.assert_not_called()
    assert scanner._sweep_failed
