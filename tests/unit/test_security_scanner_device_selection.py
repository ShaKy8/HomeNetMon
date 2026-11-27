"""The sweep picked its devices with ``is_monitored`` alone, so a monitored row with no IP (a laptop that has left
the network) reached nmap as ``None`` and logged "Security scan failed ... Wrong type for [hosts]" on every sweep.
It now scans what DeviceMonitor pings, ``device_counts.monitored_devices()``, minus printers when they are excluded.
Every test builds its own scanner; services.security_scanner.security_scanner is shared by the app."""

import logging
from unittest.mock import MagicMock, patch

import pytest

from models import Configuration, Device
from services import security_scanner as ss


@pytest.fixture
def scanner(app, monkeypatch):
    monkeypatch.setattr(ss.NetworkSecurityScanner, 'STOP_GRACE', 0.01, raising=False)
    with patch.object(ss.nmap, 'PortScanner'):
        s = ss.NetworkSecurityScanner(app)
    s.nm = MagicMock()
    s.nm.scan.side_effect = lambda ip, arguments: {'scan': {ip: {'tcp': {}}}}
    s._own_addresses = set()
    return s


def _device(db_session, ip, mac, hostname, **cols):
    d = Device(ip_address=ip, mac_address=mac, hostname=hostname, device_type=cols.pop('device_type', 'computer'),
               is_monitored=cols.pop('is_monitored', True), **cols)
    db_session.add(d)
    db_session.commit()
    return d


def _run(scanner):
    with patch.object(scanner, 'store_scan_results'), patch.object(scanner, 'process_security_alerts'):
        scanner.run_security_scan()


def test_a_monitored_row_with_no_ip_is_not_scanned(scanner, db_session, caplog):
    _device(db_session, '192.168.1.81', '00:11:22:33:44:81', 'nas.lan')
    _device(db_session, None, '6c:6e:07:11:e4:3a', 'laptop.lan')            # monitored, but has no address
    with caplog.at_level(logging.INFO, logger='services.security_scanner'):
        _run(scanner)
    assert [c.args[0] for c in scanner.nm.scan.call_args_list] == ['192.168.1.81']
    assert scanner.current_scan['total_devices'] == 1
    assert 'laptop.lan' not in caplog.text
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


def test_the_sweep_scans_what_the_monitor_pings_minus_printers(scanner, db_session):
    _device(db_session, '192.168.1.82', '00:11:22:33:44:82', 'nas.lan')
    _device(db_session, '192.168.1.83', '00:11:22:33:44:83', 'tv.lan', is_monitored=False)
    _device(db_session, '10.9.9.9', '00:11:22:33:44:84', 'elsewhere.lan')       # outside NETWORK_RANGE
    _device(db_session, '192.168.1.85', '00:11:22:33:44:85', 'printer.lan', device_type='printer')
    _device(db_session, '192.168.1.86', '00:11:22:33:44:86', 'untyped.lan', device_type=None)
    _run(scanner)
    assert sorted(c.args[0] for c in scanner.nm.scan.call_args_list) == ['192.168.1.82', '192.168.1.86']


def test_with_the_printer_exclusion_off_an_addressless_row_is_still_left_out(scanner, db_session):
    # scan_device_ports itself skips printers, so here only the selection is checked
    db_session.add(Configuration(key='exclude_printers_from_security_scan', value='false'))
    db_session.commit()
    _device(db_session, '192.168.1.87', '00:11:22:33:44:87', 'office-printer', device_type='printer')
    _device(db_session, None, '00:11:22:33:44:88', 'gone.lan')
    _run(scanner)
    assert scanner.current_scan['total_devices'] == 1
    assert scanner.nm.scan.call_count == 0


def test_hp_in_the_middle_of_a_name_is_not_a_printer(scanner, db_session):
    # "Laun-ch-p-ad" contains "hp": production auto-classified LaunchPad.local as a printer and never scanned it
    d = _device(db_session, '192.168.1.89', '00:11:22:33:44:89', 'LaunchPad.local')
    outcome = {}
    scanner.scan_device_ports(d, outcome)
    assert not outcome.get('skipped')
    assert scanner.nm.scan.call_count == 1
    assert Device.query.get(d.id).device_type == 'computer'


def test_a_name_starting_with_hp_is_still_a_printer(scanner, db_session):
    d = _device(db_session, '192.168.1.90', '00:11:22:33:44:90', 'hpidd3428.lan')
    outcome = {}
    scanner.scan_device_ports(d, outcome)
    assert outcome.get('skipped')
    assert scanner.nm.scan.call_count == 0
    assert Device.query.get(d.id).device_type == 'printer'


def test_a_sweep_logs_storing_once(scanner, db_session, caplog):
    # the sweep and store_scan_results both logged "Storing N scan results", so every sweep showed it twice
    _device(db_session, '192.168.1.91', '00:11:22:33:44:91', 'nas.lan')
    with caplog.at_level(logging.INFO, logger='services.security_scanner'), \
            patch.object(scanner, 'process_security_alerts'):
        scanner.run_security_scan()
    assert [r.getMessage() for r in caplog.records].count('Storing 0 scan results') == 1
