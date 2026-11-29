import json
from datetime import datetime, timedelta
from unittest.mock import patch

from models import Alert, Device, SecurityEvent, SecurityScan
from services.security_scanner import NetworkSecurityScanner


def test_security_coverage_is_based_on_latest_completed_observations(client, db_session):
    quiet, exposed, uncovered, legacy = [
        Device(ip_address=f'192.168.1.{number}', hostname=name, is_monitored=True)
        for number, name in [(44, 'quiet'), (45, 'exposed'), (46, 'uncovered'), (47, 'legacy')]
    ]
    db_session.add_all([quiet, exposed, uncovered, legacy])
    db_session.flush()
    now = datetime.utcnow()

    db_session.add_all([
        SecurityEvent(device_id=quiet.id, event_type='scan_completed', severity='info', message='Older scan',
                      created_at=now - timedelta(hours=26), event_metadata=json.dumps({'open_ports': 2})),
        SecurityEvent(device_id=quiet.id, event_type='scan_completed', severity='info', message='Quiet scan',
                      created_at=now - timedelta(hours=2), event_metadata={'open_ports': 0, 'baseline': True}),
        SecurityEvent(device_id=exposed.id, event_type='scan_completed', severity='info', message='Recent scan',
                      created_at=now - timedelta(hours=1),
                      event_metadata={'open_ports': 1, 'services_found': ['https'], 'baseline': False}),
        SecurityEvent(device_id=legacy.id, event_type='scan_completed', severity='info', message='Legacy scan',
                      created_at=now - timedelta(hours=26), event_metadata=json.dumps({'open_ports': 3})),
        # A port observation alone does not prove the device scan finished.
        SecurityScan(device_id=uncovered.id, ip_address=uncovered.ip_address, port=80, state='open'),
        Alert(device_id=exposed.id, alert_type='security_new_service', alert_subtype='port_443',
              severity='high', message='New service'),
        Alert(device_id=exposed.id, alert_type='security_suspicious_port', alert_subtype='port_443',
              severity='critical', message='Review service'),
        Alert(device_id=quiet.id, alert_type='security_new_service', alert_subtype='port_53',
              severity='high', message='Resolved', resolved=True),
    ])
    db_session.commit()

    response = client.get('/api/security/network-overview?hours=24')
    assert response.status_code == 200
    coverage = response.get_json()['network_overview']
    assert coverage['scanned_devices'] == 2 and coverage['total_devices'] == 4
    assert coverage['total_open_ports'] == coverage['devices_with_open_ports'] == 1
    assert coverage['open_findings'] == 2 and coverage['high_risk_devices'] == 1
    assert coverage['last_completed_at'].endswith('Z')
    observations = {item['name']: item for item in coverage['devices']}
    assert observations['quiet']['latest_open_ports'] == 0 and observations['quiet']['baseline'] is True
    assert observations['exposed']['services'] == ['https'] and observations['exposed']['baseline'] is False
    assert observations['uncovered']['coverage'] == 'missing'
    assert observations['uncovered']['latest_open_ports'] is None
    assert observations['legacy']['latest_open_ports'] == 3 and observations['legacy']['coverage'] == 'older'

    expired = client.get('/api/security/network-overview?hours=1').get_json()['network_overview']
    assert expired['scanned_devices'] == expired['total_open_ports'] == 0
    assert expired['last_completed_at'] == coverage['last_completed_at']

    alerts = client.get('/api/security/alerts?hours=24&status=active').get_json()['alerts']
    assert len(alerts) == 2 and all(alert['port'] == 443 and alert['device_id'] == exposed.id for alert in alerts)
    all_alerts = client.get('/api/security/alerts?hours=24').get_json()['alerts']
    assert len(all_alerts) == 3 and any(alert['resolved'] for alert in all_alerts)



def test_stop_waits_for_current_device_and_leaves_scan_available_for_restart(app, db_session):
    db_session.add_all([
        Device(ip_address='192.168.1.61', hostname='first', is_monitored=True),
        Device(ip_address='192.168.1.62', hostname='second', is_monitored=True),
    ])
    db_session.commit()

    with patch('services.security_scanner.nmap.PortScanner'):
        scanner = NetworkSecurityScanner(app)

    def request_stop(device, outcome):
        assert not scanner.start_background_scan()['success']
        assert scanner.stop_current_scan()['success']
        assert scanner.get_scan_progress()['status'] == 'stopping'
        return []

    with patch.object(scanner, 'scan_device_ports', side_effect=request_stop) as scan:
        scanner.run_security_scan()
        assert scan.call_count == 1
        progress = scanner.get_scan_progress()
        assert progress['status'] == 'stopped' and not progress['active']
        assert progress['devices_scanned'] == 0
    assert SecurityEvent.query.count() == 0

    with patch.object(scanner, 'scan_device_ports', return_value=[]):
        scanner.run_security_scan()
    progress = scanner.get_scan_progress()
    assert progress['status'] == 'completed' and not progress['active']
    assert progress['devices_scanned'] == 2
    assert SecurityEvent.query.filter_by(event_type='scan_completed').count() == 2
