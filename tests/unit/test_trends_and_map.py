import time
from datetime import datetime, timedelta

from models import Configuration, Device, InterfaceBandwidth, MonitoringData, WanCheck
from services.network_topology import NetworkTopologyEngine


def test_trends_uses_selected_hours_and_represents_gaps(client, db_session, sample_device):
    now = datetime.utcnow().replace(minute=15, second=0, microsecond=0)
    db_session.add_all([
        MonitoringData(device_id=sample_device.id, timestamp=now - timedelta(hours=1), response_time=None),
        MonitoringData(device_id=sample_device.id, timestamp=now - timedelta(hours=3), response_time=20),
        MonitoringData(device_id=sample_device.id, timestamp=now - timedelta(hours=40), response_time=140),
    ])
    db_session.commit()

    response = client.get('/api/analytics/network-trends?hours=24')
    assert response.status_code == 200
    payload = response.get_json()
    assert payload['hours'] == 24 and payload['granularity'] == 'hour'
    assert payload['analysis']['data_points'] == 2
    measured = [row for row in payload['trend_data'] if row['total_pings']]
    assert [(row['avg_response_time'], row['success_rate']) for row in measured] == [(20, 100), (None, 0)]
    assert any(row['success_rate'] is None for row in payload['trend_data'])
    assert all(row['timestamp'].endswith('Z') for row in payload['trend_data'])

    payload = client.get('/api/analytics/network-trends?days=7').get_json()
    assert payload['analysis']['data_points'] == 3
    assert payload['analysis']['response_trend'] == 'insufficient_data'
    assert payload['granularity'] == 'day'


def test_coverage_keeps_unsampled_hours_and_averages_replies(client, db_session, sample_device):
    now = datetime.utcnow() - timedelta(minutes=2)
    empty = client.get('/api/analytics/usage-patterns?hours=24').get_json()
    assert empty['insights']['peak_hour'] is None
    assert empty['insights']['total_data_points'] == 0

    db_session.add_all([
        MonitoringData(device_id=sample_device.id, timestamp=now, response_time=None),
        MonitoringData(device_id=sample_device.id, timestamp=now, response_time=24),
        MonitoringData(device_id=sample_device.id, timestamp=now - timedelta(days=2), response_time=140),
    ])
    db_session.commit()

    coverage = client.get('/api/analytics/usage-patterns?hours=24').get_json()
    assert coverage['hours'] == 24 and coverage['insights']['total_data_points'] == 2
    assert coverage['hourly_patterns'][now.hour]['success_rate'] == 50
    assert coverage['hourly_patterns'][(now.hour + 1) % 24]['success_rate'] is None
    assert coverage['daily_trends'][0]['avg_response_time'] == 24
    assert coverage['weekly_patterns'][now.weekday()]['total_pings'] == 2
    assert coverage['weekly_patterns'][now.weekday()]['success_rate'] == 50


def test_device_rankings_bypass_unsampled_devices(client, db_session, sample_device):
    silent = Device(ip_address='192.168.1.92', hostname='unsampled', is_monitored=True)
    db_session.add_all([
        silent,
        MonitoringData(device_id=sample_device.id, timestamp=datetime.utcnow(), response_time=None),
    ])
    db_session.commit()
    payload = client.get('/api/analytics/device-insights?hours=24').get_json()
    assert payload['summary']['sampled_devices'] == 1
    assert payload['summary']['total_monitored'] == 2
    assert [(row['id'], row['uptime']) for row in payload['least_reliable']] == [(sample_device.id, 0)]


def test_bandwidth_timeline_uses_utc_on_non_utc_host(client, db_session, monkeypatch):
    hour = datetime.utcnow().replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
    db_session.add(InterfaceBandwidth(
        interface='eth0', timestamp=hour + timedelta(minutes=15), interval_seconds=300, mbps_in=4,
    ))
    db_session.commit()

    try:
        with monkeypatch.context() as local_env:
            local_env.setenv('TZ', 'UTC-09')
            time.tzset()
            response = client.get('/api/monitoring/bandwidth/timeline?hours=2&interval=hour')
    finally:
        time.tzset()

    assert response.status_code == 200
    timeline = response.get_json()['timeline']
    assert [row['timestamp'] for row in timeline] == [hour.strftime('%Y-%m-%d %H:%M:%S')]


def test_map_gateway_uses_wan_observation_or_explicit_override(db_session, sample_device):
    gateway = Device(
        ip_address='192.168.1.254', hostname='measured-gateway', device_group='Infrastructure',
        room_location='Office', last_seen=datetime.utcnow(),
    )
    candidate = Device(ip_address='192.168.1.1', hostname='unverified-candidate')
    db_session.add_all([gateway, candidate, WanCheck(gateway_ip=gateway.ip_address, gateway_up=True)])
    db_session.commit()

    engine = NetworkTopologyEngine()
    nodes = engine._generate_visualization_data([gateway, candidate, sample_device], {}, {})['nodes']
    assert [node['id'] for node in nodes if node['is_gateway']] == [gateway.id]
    measured = nodes[0]
    assert measured['device_group'] == 'Infrastructure' and measured['room_location'] == 'Office'
    assert measured['last_seen'].endswith('Z')

    Configuration.set_value('wan_gateway_ip', candidate.ip_address, 'network')
    db_session.commit()
    nodes = engine._generate_visualization_data([gateway, candidate], {}, {})['nodes']
    assert [node['id'] for node in nodes if node['is_gateway']] == [candidate.id]
