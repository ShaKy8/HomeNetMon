from collections import Counter
from flask import Blueprint, request, jsonify
from datetime import datetime, timedelta
from sqlalchemy.orm import joinedload
from services.device_counts import monitored_devices
from services.security_scanner import security_scanner
from models import db, Device, SecurityScan, SecurityEvent, Alert
from api.rate_limited_endpoints import create_endpoint_limiter
import json

security_bp = Blueprint('security', __name__)


@security_bp.route('/summary', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_security_summary():
    """Get security summary statistics"""
    try:
        hours = request.args.get('hours', default=24, type=int)

        # Cap at 30 days
        if hours > 720:
            hours = 720

        summary = security_scanner.get_security_summary(hours)

        return jsonify({
            'success': True,
            'summary': summary,
            'period_hours': hours
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@security_bp.route('/alerts', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_security_alerts():
    """Get recent security alerts"""
    try:
        hours = request.args.get('hours', default=24, type=int)
        hours = max(1, min(720, hours))
        limit = max(1, min(100, request.args.get('limit', default=50, type=int)))

        start_time = datetime.utcnow() - timedelta(hours=hours)

        # Query security alerts
        alerts = Alert.query.options(joinedload(Alert.device)).filter(
            Alert.alert_type.startswith('security_', autoescape=True),
            Alert.created_at >= start_time
        )
        if request.args.get('status') == 'active':
            alerts = alerts.filter(Alert.resolved.is_(False))
        alerts = alerts.order_by(Alert.created_at.desc(), Alert.id.desc()).limit(limit).all()

        alerts_data = []
        for alert in alerts:
            subtype = alert.alert_subtype or ''
            port = subtype.removeprefix('port_')
            alert_data = {
                'id': alert.id,
                'device_id': alert.device_id,
                'device_name': alert.device.display_name if alert.device else f"Device {alert.device_id}",
                'alert_type': alert.alert_type.replace('security_', ''),
                'severity': alert.severity,
                'message': alert.message,
                'port': int(port) if subtype.startswith('port_') and port.isascii() and port.isdecimal() else None,
                'service': None,
                'version': None,
                'risk_score': None,
                'resolved': alert.resolved,
                'created_at': alert.created_at.isoformat() + 'Z',
                'acknowledged': alert.acknowledged,
                'acknowledged_at': alert.acknowledged_at.isoformat() + 'Z' if alert.acknowledged_at else None
            }
            alerts_data.append(alert_data)

        return jsonify({
            'success': True,
            'alerts': alerts_data,
            'count': len(alerts_data),
            'period_hours': hours
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@security_bp.route('/device/<int:device_id>/scan', methods=['POST'])
@create_endpoint_limiter('critical')
def scan_device(device_id):
    """Manually trigger a security scan for a specific device"""
    try:
        result = security_scanner.manual_scan_device(device_id)

        return jsonify(result)

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@security_bp.route('/device/<int:device_id>/ports', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_device_ports(device_id):
    """Get open ports and services for a specific device"""
    try:
        device = Device.query.get(device_id)
        if not device:
            return jsonify({'error': 'Device not found'}), 404

        hours = request.args.get('hours', default=24, type=int)
        start_time = datetime.utcnow() - timedelta(hours=hours)

        # Get recent scan results for this device
        scans = db.session.query(SecurityScan).filter(
            SecurityScan.device_id == device_id,
            SecurityScan.scanned_at >= start_time,
            SecurityScan.state == 'open'
        ).order_by(
            SecurityScan.port
        ).all()

        ports_data = []
        total_risk_score = 0

        for scan in scans:
            port_info = {
                'port': scan.port,
                'service': scan.service,
                'version': scan.version,
                'product': scan.product,
                'risk_score': scan.risk_score,
                'confidence': scan.confidence,
                'scanned_at': scan.scanned_at.isoformat() + 'Z'
            }
            ports_data.append(port_info)
            total_risk_score += scan.risk_score

        # Calculate average risk score
        avg_risk_score = total_risk_score / len(ports_data) if ports_data else 0

        # Determine overall security status
        if avg_risk_score >= 7:
            security_status = 'critical'
        elif avg_risk_score >= 5:
            security_status = 'high'
        elif avg_risk_score >= 3:
            security_status = 'medium'
        else:
            security_status = 'low'

        return jsonify({
            'success': True,
            'device_id': device_id,
            'device_name': device.display_name,
            'open_ports': ports_data,
            'port_count': len(ports_data),
            'avg_risk_score': avg_risk_score,
            'security_status': security_status,
            'period_hours': hours
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@security_bp.route('/network-overview', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_network_security_overview():
    """Get network-wide security overview"""
    try:
        hours = max(1, min(720, request.args.get('hours', default=24, type=int)))
        start_time = datetime.utcnow() - timedelta(hours=hours)
        devices = monitored_devices()
        device_ids = [device.id for device in devices]

        latest = db.session.query(
            SecurityEvent.device_id, SecurityEvent.created_at, SecurityEvent.event_metadata,
            db.func.row_number().over(
                partition_by=SecurityEvent.device_id,
                order_by=(SecurityEvent.created_at.desc(), SecurityEvent.id.desc())
            ).label('rank'),
        ).filter(SecurityEvent.event_type == 'scan_completed', SecurityEvent.device_id.in_(device_ids)).subquery()
        observations = {event.device_id: event for event in db.session.query(
            latest.c.device_id, latest.c.created_at, latest.c.event_metadata
        ).filter(latest.c.rank == 1)}

        findings = db.session.query(Alert.device_id, Alert.severity, Alert.alert_type).filter(
            Alert.alert_type.startswith('security_', autoescape=True),
            Alert.resolved.is_(False), Alert.created_at >= start_time
        ).all()
        last_scan = max((event.created_at for event in observations.values()), default=None)
        network_data = {
            'total_devices': len(devices),
            'scanned_devices': 0,
            'devices_with_open_ports': 0,
            'total_open_ports': 0,
            'high_risk_devices': len({row.device_id for row in findings if row.severity in ('high', 'critical')}),
            'open_findings': len(findings),
            'devices_with_findings': len({row.device_id for row in findings}),
            'findings_by_type': dict(Counter(row.alert_type.removeprefix('security_') for row in findings)),
            'findings_by_severity': dict(Counter(row.severity for row in findings)),
            'last_completed_at': last_scan.isoformat() + 'Z' if last_scan else None,
            'devices': [],
        }
        for device in sorted(devices, key=lambda device: device.display_name.casefold()):
            event = observations.get(device.id)
            metadata = event.event_metadata if event else None
            if isinstance(metadata, str):  # older completion records stored a JSON string in the JSON column
                try:
                    metadata = json.loads(metadata)
                except ValueError:
                    metadata = None
            if not isinstance(metadata, dict):
                metadata = {}
            ports = metadata.get('open_ports')
            if type(ports) is not int or ports < 0:
                ports = None
            risk = metadata.get('avg_risk_score')
            if not isinstance(risk, (int, float)):
                risk = None
            services = metadata.get('services_found')
            recent = event is not None and event.created_at >= start_time
            if recent:
                network_data['scanned_devices'] += 1
                if ports:
                    network_data['devices_with_open_ports'] += 1
                    network_data['total_open_ports'] += ports

            network_data['devices'].append({
                'id': device.id,
                'name': device.display_name,
                'ip_address': device.ip_address,
                'open_ports': ports or 0,
                'latest_open_ports': ports,
                'avg_risk_score': risk or 0,
                'security_status': ('unknown' if risk is None else 'high' if risk >= 6 else
                                    'medium' if risk >= 4 else 'low'),
                'services': services if isinstance(services, list) else [],
                'coverage': 'recent' if recent else 'older' if event else 'missing',
                'baseline': metadata.get('baseline'),
                'last_scanned_at': event.created_at.isoformat() + 'Z' if event else None,
            })

        return jsonify({
            'success': True,
            'network_overview': network_data,
            'period_hours': hours,
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@security_bp.route('/run-scan', methods=['POST'])
@create_endpoint_limiter('critical')
def run_network_scan():
    """Manually trigger a network-wide security scan"""
    try:
        # Start the background security scan
        result = security_scanner.start_background_scan()

        if result['success']:
            return jsonify({
                'success': True,
                'message': result['message'],
                'scan_started': True
            })
        else:
            return jsonify({
                'success': False,
                'error': result['error']
            }), 400

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@security_bp.route('/scan-progress', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_scan_progress():
    """Get current scan progress"""
    try:
        progress = security_scanner.get_scan_progress()

        # Add duration if scan is running or completed
        if progress['start_time']:
            start_time = progress['start_time']
            if isinstance(start_time, str):
                start_time = datetime.fromisoformat(start_time.replace('Z', '+00:00'))

            if progress['active']:
                duration = (datetime.utcnow() - start_time).total_seconds()
            elif progress['end_time']:
                end_time = progress['end_time']
                if isinstance(end_time, str):
                    end_time = datetime.fromisoformat(end_time.replace('Z', '+00:00'))
                duration = (end_time - start_time).total_seconds()
            else:
                duration = 0

            progress['started_at'] = start_time.isoformat() + ('Z' if start_time.tzinfo is None else '')
            progress['duration_seconds'] = int(duration)
            progress['duration_formatted'] = f"{int(duration // 60)}m {int(duration % 60)}s"

        return jsonify({
            'success': True,
            'progress': progress
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@security_bp.route('/stop-scan', methods=['POST'])
@create_endpoint_limiter('strict')
def stop_network_scan():
    """Stop the currently running network security scan"""
    try:
        result = security_scanner.stop_current_scan()

        if result['success']:
            return jsonify({
                'success': True,
                'message': result['message'],
                'scan_stopped': True
            })
        else:
            return jsonify({
                'success': False,
                'error': result['error']
            }), 400

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@security_bp.route('/risk-assessment', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_risk_assessment():
    """Get network risk assessment"""
    try:
        hours = request.args.get('hours', default=168, type=int)  # Default 7 days
        start_time = datetime.utcnow() - timedelta(hours=hours)

        # Get all security alerts in the time period
        security_alerts = db.session.query(Alert).filter(
            Alert.alert_type.startswith('security_', autoescape=True),
            Alert.created_at >= start_time
        ).all()

        # Analyze risk trends
        risk_data = {
            'overall_risk_level': 'low',
            'risk_score': 0,
            'critical_issues': 0,
            'high_risk_issues': 0,
            'medium_risk_issues': 0,
            'low_risk_issues': 0,
            'recommendations': []
        }

        for alert in security_alerts:
            if alert.severity == 'critical':
                risk_data['critical_issues'] += 1
                risk_data['risk_score'] += 10
            elif alert.severity == 'high':
                risk_data['high_risk_issues'] += 1
                risk_data['risk_score'] += 7
            elif alert.severity == 'medium':
                risk_data['medium_risk_issues'] += 1
                risk_data['risk_score'] += 4
            else:
                risk_data['low_risk_issues'] += 1
                risk_data['risk_score'] += 1

        # Determine overall risk level
        if risk_data['critical_issues'] > 0 or risk_data['risk_score'] > 50:
            risk_data['overall_risk_level'] = 'critical'
        elif risk_data['high_risk_issues'] > 2 or risk_data['risk_score'] > 30:
            risk_data['overall_risk_level'] = 'high'
        elif risk_data['medium_risk_issues'] > 5 or risk_data['risk_score'] > 15:
            risk_data['overall_risk_level'] = 'medium'

        # Generate recommendations
        if risk_data['critical_issues'] > 0:
            risk_data['recommendations'].append("Immediate attention required: Critical security issues detected")
        if risk_data['high_risk_issues'] > 0:
            risk_data['recommendations'].append("Review and secure high-risk services")

        # Add more specific recommendations based on common issues
        risk_data['recommendations'].extend([
            "Enable automatic security scanning",
            "Regularly update device firmware",
            "Consider using a network firewall",
            "Monitor for unauthorized devices"
        ])

        return jsonify({
            'success': True,
            'risk_assessment': risk_data,
            'period_hours': hours
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500
