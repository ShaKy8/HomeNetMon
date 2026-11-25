"""The collection cycle picked its devices with ``is_monitored`` alone, so a monitored row with no IP (a laptop that
has left the network) was measured every cycle and logged "47/48 devices" in production. It now measures what
DeviceMonitor pings, ``device_counts.monitored_devices()``."""

from unittest.mock import patch

import pytest

from models import Device
from services.performance_monitor import PerformanceMonitor


@pytest.fixture
def measured(app):
    """Run one collection cycle and return the device ids it tried to measure."""
    monitor = PerformanceMonitor(app)
    ids = []

    def collect(device_id, collection_period):
        ids.append(device_id)
        return True
    with patch.object(monitor, 'collect_device_performance_metrics', side_effect=collect), \
            patch.object(monitor, '_emit_network_performance_summary'):
        def run():
            monitor.collect_all_devices_performance()
            return ids
        yield run


def _device(db_session, ip, mac, hostname, **cols):
    d = Device(ip_address=ip, mac_address=mac, hostname=hostname, device_type='computer',
               is_monitored=cols.pop('is_monitored', True), **cols)
    db_session.add(d)
    db_session.commit()
    return d.id


def test_a_monitored_row_with_no_ip_is_not_measured(measured, db_session):
    nas = _device(db_session, '192.168.1.91', '00:11:22:33:44:91', 'nas.lan')
    _device(db_session, None, '6c:6e:07:11:e4:3a', 'laptop.lan')            # monitored, but has no address
    assert measured() == [nas]


def test_the_cycle_measures_what_the_monitor_pings(measured, db_session):
    nas = _device(db_session, '192.168.1.92', '00:11:22:33:44:92', 'nas.lan')
    _device(db_session, '192.168.1.93', '00:11:22:33:44:93', 'tv.lan', is_monitored=False)
    _device(db_session, '10.9.9.9', '00:11:22:33:44:94', 'elsewhere.lan')       # outside NETWORK_RANGE
    assert measured() == [nas]
