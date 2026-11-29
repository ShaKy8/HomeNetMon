import ipaddress
import json
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from uuid import uuid4

from flask import Blueprint, Response, current_app, jsonify, request
from sqlalchemy import func, or_
from sqlalchemy.orm import joinedload

from api.config import _set
from api.rate_limited_endpoints import create_endpoint_limiter
from core.error_handler import DatabaseError, ResourceNotFoundError, ValidationError, handle_errors
from core.host_policy import lan_service_url_problem
from models import Alert, Configuration, Device, InterfaceBandwidth, MonitoringData, db
from monitoring.monitor import DeviceMonitor
from monitoring.service_checks import (DNS_KEY, DNS_NAME_ERROR, HTTP_KEY, MAX_NAMED_MONITORS, MONITORS_KEY,
                                       MONITOR_NAME_LIMIT, stored_monitors, valid_dns_name)
from services.connection_history import connection_history, connection_history_csv
from services.device_counts import current_network_range
from services.overview_changes import recent_overview_changes
from services.overview_issues import active_overview
from services.pagination import create_pagination_response, paginator

monitoring_bp = Blueprint('monitoring', __name__)

# Simple cache for background activity endpoint (30-second cache)
_background_activity_cache = {
    'data': None,
    'timestamp': 0,
    'ttl': 30  # 30 seconds
}

def _get_cached_background_activity():
    """Get cached background activity data if still valid"""
    current_time = time.time()
    if (_background_activity_cache['data'] is not None and
        current_time - _background_activity_cache['timestamp'] < _background_activity_cache['ttl']):
        return _background_activity_cache['data']
    return None

def _cache_background_activity(data):
    """Cache background activity data"""
    _background_activity_cache['data'] = data
    _background_activity_cache['timestamp'] = time.time()

def get_current_network_range():
    """Get the currently configured network range"""
    try:
        from models import Configuration
        return Configuration.get_value('network_range', '192.168.86.0/24')
    except (ImportError, AttributeError) as e:
        # Fallback to config if database is not available
        from config import Config
        return Config.NETWORK_RANGE

def is_device_in_network_range(device_ip, network_range):
    """Check if a device IP is within the specified network range"""
    try:
        network = ipaddress.ip_network(network_range, strict=False)
        ip = ipaddress.ip_address(device_ip)
        return ip in network
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as e:
        return False

def filter_devices_by_network_range(query, network_range=None):
    """Filter device query by current network range"""
    if network_range is None:
        network_range = get_current_network_range()

    try:
        network = ipaddress.ip_network(network_range, strict=False)
        # Create a filter for devices within the network range
        network_base = str(network.network_address)
        network_parts = network_base.split('.')

        if network.prefixlen >= 24:
            # /24 or smaller network - filter by first 3 octets
            prefix = f"{network_parts[0]}.{network_parts[1]}.{network_parts[2]}."
            return query.filter(Device.ip_address.like(f"{prefix}%"))
        elif network.prefixlen >= 16:
            # /16 to /23 network - filter by first 2 octets
            prefix = f"{network_parts[0]}.{network_parts[1]}."
            return query.filter(Device.ip_address.like(f"{prefix}%"))
        elif network.prefixlen >= 8:
            # /8 to /15 network - filter by first octet
            prefix = f"{network_parts[0]}."
            return query.filter(Device.ip_address.like(f"{prefix}%"))
        else:
            # Larger networks - return all devices
            return query
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError, AttributeError) as e:
        # If network parsing fails, return original query
        return query


@monitoring_bp.route('/data', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_monitoring_data():
    """Get monitoring data with optional filtering and pagination"""
    try:
        # Query parameters
        device_id = request.args.get('device_id', type=int)
        hours = request.args.get('hours', default=24, type=int)

        # Validate parameters
        if hours > 168:  # Max 7 days
            hours = 168

        # Build query with eager loading to avoid N+1 queries
        cutoff = datetime.utcnow() - timedelta(hours=hours)
        query = MonitoringData.query.options(
            joinedload(MonitoringData.device)
        ).filter(MonitoringData.timestamp >= cutoff)

        if device_id:
            query = query.filter(MonitoringData.device_id == device_id)

        # Order by timestamp (newest first)
        query = query.order_by(MonitoringData.timestamp.desc())

        # Pagination: ?limit= (what the device page sends) is an alias of ?per_page=, capped at 2000
        page, per_page = paginator.get_request_pagination()
        limit = request.args.get('limit', type=int)
        if limit:
            per_page = max(1, min(limit, 2000))

        pagination_result = paginator.paginate_query(
            query,
            page=page,
            per_page=per_page,
            error_out=False,
            max_per_page=2000,
        )

        monitoring_data = pagination_result['items']

        # Convert to dict format with device info
        data = []
        for item in monitoring_data:
            item_dict = item.to_dict()
            item_dict['device_name'] = item.device.display_name
            item_dict['device_ip'] = item.device.ip_address
            data.append(item_dict)

        return jsonify({
            'monitoring_data': data,
            'pagination': {
                'page': pagination_result['page'],
                'per_page': pagination_result['per_page'],
                'total': pagination_result['total'],
                'pages': pagination_result['pages'],
                'has_prev': pagination_result['has_prev'],
                'has_next': pagination_result['has_next']
            },
            'hours': hours
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@lru_cache(maxsize=1)
def _cached_live_ping_scan(network_range_str, cache_key):
    """Cached live ping scan to avoid repeated scans"""
    try:
        # Use fping for fast network-wide ping
        result = subprocess.run(
            ['fping', '-g', network_range_str, '-q', '-a'],
            capture_output=True, text=True, timeout=30, shell=False
        )

        if result.returncode in [0, 1]:  # 0 = all responded, 1 = some responded
            online_ips = [ip.strip() for ip in result.stdout.split('\n') if ip.strip()]
            return len(online_ips), online_ips
        else:
            return 0, []
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError, FileNotFoundError):
        # Fallback: no live ping data available
        return 0, []

def get_live_network_stats(network_range):
    """Get live network statistics using fping"""
    # Create cache key based on current time (cache for 30 seconds)
    cache_key = int(time.time() // 30)  # 30-second cache buckets

    # Clear cache if it's getting too old
    if hasattr(_cached_live_ping_scan, 'cache_info'):
        _cached_live_ping_scan.cache_clear()

    online_count, online_ips = _cached_live_ping_scan(network_range, cache_key)
    return {
        'live_devices_online': online_count,
        'live_scan_available': online_count > 0,
        'online_ips': online_ips
    }


ALERT_STATUSES = ('active', 'unacknowledged', 'acknowledged', 'resolved', 'all')
ALERT_SEVERITIES = ('critical', 'high', 'warning', 'medium', 'low', 'info')


def _alert_params(source):
    """Normalise filter parameters from request.args (GET) or a JSON body (POST)."""
    get = source.get
    def as_int(key):
        value = get(key)
        try:
            return int(value) if value not in (None, '') else None
        except (TypeError, ValueError):
            return None
    def as_id(key):
        value = as_int(key)
        return value if value is not None and 0 < value < 2**63 else None
    severity = get('severity') or ''
    severities = [x.strip().lower() for x in severity.split(',') if x.strip()] if isinstance(severity, str) else list(severity or [])
    status = (get('status') or '').lower()
    if not status:
        # legacy ?resolved=true|false
        resolved = get('resolved')
        if isinstance(resolved, bool):
            status = 'resolved' if resolved else 'active'
        elif isinstance(resolved, str) and resolved:
            status = 'resolved' if resolved.lower() == 'true' else 'active'
        else:
            status = 'active'
    if status not in ALERT_STATUSES:
        status = 'active'
    hours = as_int('hours')
    return {
        'severities': [x for x in severities if x in ALERT_SEVERITIES],
        'status': status,
        'hours': 168 if hours is None else max(0, hours),
        'device_id': as_id('device_id'),
        'alert_id': as_id('alert_id'),
        'alert_type': (get('alert_type') or '').strip() or None,
        'alert_type_prefix': (get('alert_type_prefix') or '').strip() or None,
        'q': (get('q') or '').strip() or None,
        'sort': 'priority_score' if get('sort') == 'priority_score' else 'created_at',
    }


def _alert_base_query(params):
    """Alert query with every filter except severity and status applied."""
    query = Alert.query.options(joinedload(Alert.device))
    if params['hours']:
        query = query.filter(Alert.created_at >= datetime.utcnow() - timedelta(hours=params['hours']))
    if params['device_id']:
        query = query.filter(Alert.device_id == params['device_id'])
    if params['alert_id']:
        query = query.filter(Alert.id == params['alert_id'])
    if params['alert_type']:
        query = query.filter(Alert.alert_type == params['alert_type'])
    if params['alert_type_prefix']:
        query = query.filter(Alert.alert_type.like(f"{params['alert_type_prefix']}%"))
    if params['q']:
        needle = f"%{params['q']}%"
        query = query.join(Device, Alert.device_id == Device.id).filter(or_(
            Alert.message.ilike(needle), Alert.alert_type.ilike(needle),
            Device.hostname.ilike(needle), Device.custom_name.ilike(needle), Device.ip_address.ilike(needle),
        ))
    return query


def _apply_status(query, status):
    if status == 'active':
        return query.filter(Alert.resolved == False)
    if status == 'unacknowledged':
        return query.filter(Alert.resolved == False, Alert.acknowledged == False)
    if status == 'acknowledged':
        return query.filter(Alert.resolved == False, Alert.acknowledged == True)
    if status == 'resolved':
        return query.filter(Alert.resolved == True)
    return query


def _alert_query(params):
    query = _alert_base_query(params)
    if params['severities']:
        query = query.filter(Alert.severity.in_(params['severities']))
    return _apply_status(query, params['status'])


@monitoring_bp.route('/alerts', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_alerts():
    """List alerts with server-side filtering, facets and paging.

    Query: severity (csv of critical|high|warning|medium|low|info), status
    (active default | unacknowledged | acknowledged | resolved | all), hours
    (168 default, 0 = all time), device_id, alert_id (includes all statuses and ages),
    alert_type, alert_type_prefix, q
    (message / device name / IP substring), sort (created_at | priority_score),
    page, per_page (50 default, 200 max).
    """
    try:
        params = _alert_params(request.args)
        page = max(1, request.args.get('page', default=1, type=int) or 1)
        if 'alert_id' in request.args and params['alert_id'] is None:
            return jsonify({'error': 'alert_id must be a positive integer'}), 400
        if params['alert_id'] is not None:
            # The other link parameters are fallback context if the alert has expired.
            params.update(status='all', hours=0, severities=[], device_id=None, alert_type=None,
                          alert_type_prefix=None, q=None)
            page = 1
        elif 'device_id' in request.args and params['device_id'] is None:
            return jsonify({'error': 'device_id must be a positive integer'}), 400
        per_page = request.args.get('per_page', type=int) or request.args.get('limit', type=int) or 50
        per_page = max(1, min(per_page, 200))

        query = _alert_query(params)
        if params['sort'] == 'priority_score':
            query = query.order_by(Alert.priority_score.desc().nullslast(), Alert.created_at.desc())
        else:
            query = query.order_by(Alert.created_at.desc())
        total = query.order_by(None).count()
        alerts = query.offset((page - 1) * per_page).limit(per_page).all()
        alerts_data = [alert.to_dict() for alert in alerts]

        base = _alert_base_query(params)
        by_status = {
            'active': base.filter(Alert.resolved == False).order_by(None).count(),
            'unacknowledged': base.filter(Alert.resolved == False, Alert.acknowledged == False).order_by(None).count(),
            'resolved': base.filter(Alert.resolved == True).order_by(None).count(),
        }
        severity_rows = _apply_status(base, params['status']).with_entities(Alert.severity, func.count(Alert.id))\
            .group_by(Alert.severity).all()
        by_severity = {sev: 0 for sev in ALERT_SEVERITIES}
        for sev, n in severity_rows:
            by_severity[sev or 'info'] = by_severity.get(sev or 'info', 0) + n

        pages = max(1, (total + per_page - 1) // per_page)
        return jsonify({
            'alerts': alerts_data,
            'count': len(alerts_data),
            'pagination': {'page': page, 'per_page': per_page, 'total': total, 'pages': pages,
                           'has_prev': page > 1, 'has_next': page < pages},
            'facets': {'severity': by_severity, 'status': by_status},
            'filters': {k: v for k, v in params.items()},
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@monitoring_bp.route('/alerts/<int:alert_id>/acknowledge', methods=['POST'])
@create_endpoint_limiter('strict')
def acknowledge_alert(alert_id):
    """Acknowledge an alert"""
    try:
        alert = Alert.query.get_or_404(alert_id)

        data = request.get_json() or {}
        acknowledged_by = data.get('acknowledged_by', 'api_user')

        alert.acknowledge(acknowledged_by)

        # Emit real-time update
        try:
            from flask import current_app
            if hasattr(current_app, 'emit_alert_update'):
                current_app.emit_alert_update(alert, 'acknowledged')
        except Exception as e:
            current_app.logger.error(f"Error emitting alert acknowledgment update: {e}")

        return jsonify(alert.to_dict())

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@monitoring_bp.route('/alerts/acknowledge-all', methods=['POST'])
@create_endpoint_limiter('bulk')
def acknowledge_all_alerts():
    """Acknowledge every open alert matching the body's filters (same keys as GET /alerts)."""
    try:
        data = request.get_json(silent=True) or {}
        acknowledged_by = data.get('acknowledged_by', 'web_user')
        params = _alert_params(data)
        for key in ('alert_id', 'device_id'):
            if key in data and params[key] is None:
                return jsonify({'error': f'{key} must be a positive integer'}), 400
        if 'hours' not in data:
            params['hours'] = 0   # "all" means every open alert unless a window is given
        ids = [row[0] for row in _alert_query(params).filter(Alert.resolved == False, Alert.acknowledged == False)
               .with_entities(Alert.id).order_by(None).all()]
        acknowledged_count = 0
        if ids:
            acknowledged_count = Alert.query.filter(Alert.id.in_(ids)).update(
                {'acknowledged': True, 'acknowledged_at': datetime.utcnow(), 'acknowledged_by': acknowledged_by},
                synchronize_session=False,
            )
        db.session.commit()
        _emit_alerts_changed('acknowledged', acknowledged_count)
        return jsonify({
            'message': f'Acknowledged {acknowledged_count} alerts',
            'count': acknowledged_count
        })

    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500


def _emit_alerts_changed(action, count):
    """One Socket.IO event after a bulk change so open pages reload once."""
    try:
        emit = getattr(current_app, 'emit_alerts_changed', None)
        if emit and count:
            emit(action, count)
    except Exception as e:
        current_app.logger.debug(f"alerts_changed emit skipped: {e}")

@monitoring_bp.route('/alerts/<int:alert_id>/resolve', methods=['POST'])
@create_endpoint_limiter('strict')
def resolve_alert(alert_id):
    """Resolve an alert"""
    try:
        alert = Alert.query.get_or_404(alert_id)

        alert.resolve()

        # Emit real-time update
        try:
            from flask import current_app
            if hasattr(current_app, 'emit_alert_update'):
                current_app.emit_alert_update(alert, 'resolved')
        except Exception as e:
            current_app.logger.error(f"Error emitting alert resolution update: {e}")

        return jsonify(alert.to_dict())

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@monitoring_bp.route('/alerts/<int:alert_id>', methods=['DELETE'])
@create_endpoint_limiter('strict')
def delete_alert(alert_id):
    """Delete a specific alert"""
    try:
        from sqlalchemy.orm import joinedload
        alert = Alert.query.options(joinedload(Alert.device)).get_or_404(alert_id)

        # Store alert info for response
        alert_info = {
            'id': alert.id,
            'device_name': alert.device.display_name,
            'device_ip': alert.device.ip_address,
            'alert_type': alert.alert_type,
            'message': alert.message
        }
        # The device page reloads on an alert_update naming its device; read the id while the row still exists
        device_id = alert.device_id

        db.session.delete(alert)
        db.session.commit()

        # Emit real-time update
        try:
            from flask import current_app
            if hasattr(current_app, 'socketio'):
                # Emit deletion event
                current_app.socketio.emit('alert_update', {
                    'type': 'alert_update',
                    'alert': {
                        'id': alert_info['id'],
                        'device_id': device_id,
                        'device_name': alert_info['device_name'],
                        'device_ip': alert_info['device_ip'],
                        'action': 'deleted'
                    },
                    'action': 'deleted',
                    'timestamp': datetime.utcnow().isoformat() + 'Z'
                })
        except Exception as e:
            current_app.logger.error(f"Error emitting alert deletion update: {e}")

        # Brief pause for individual deletions (2 minutes)
        from flask import current_app
        if hasattr(current_app, 'alert_manager'):
            current_app.alert_manager.set_alert_pause(2)

        return jsonify({
            'message': f'Alert deleted successfully',
            'deleted_alert': alert_info,
            'alert_generation_paused': '2 minutes'
        })

    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

@monitoring_bp.route('/alerts/delete-all', methods=['DELETE'])
@create_endpoint_limiter('critical')
def delete_all_alerts():
    """Delete all alerts"""
    try:
        data = request.get_json() or {}
        confirm = data.get('confirm', False)

        if not confirm:
            return jsonify({
                'error': 'Please confirm deletion by sending {"confirm": true}',
                'warning': 'This action will permanently delete all alerts and cannot be undone'
            }), 400

        # Count alerts before deletion
        total_alerts = Alert.query.count()
        active_alerts = Alert.query.filter_by(resolved=False).count()

        # Delete all alerts
        deleted_count = Alert.query.delete()
        db.session.commit()

        # Pause alert generation for 10 minutes to prevent immediate regeneration
        from flask import current_app
        if hasattr(current_app, 'alert_manager'):
            current_app.alert_manager.set_alert_pause(10)

        return jsonify({
            'message': f'Successfully deleted {deleted_count} alerts',
            'total_deleted': deleted_count,
            'previously_active': active_alerts,
            'previously_total': total_alerts,
            'alert_generation_paused': '10 minutes'
        })

    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

@monitoring_bp.route('/alerts/bulk-delete', methods=['DELETE'])
@create_endpoint_limiter('critical')
def bulk_delete_alerts():
    """Delete alerts by specific criteria (type, status, etc.)"""
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            data = {}

        # Build query based on criteria
        query = Alert.query
        criteria_used = []

        # Filter by id (the alerts page's "Delete selected")
        if 'alert_ids' in data:
            alert_ids = data['alert_ids']
            if not isinstance(alert_ids, list) or not alert_ids:
                return jsonify({'error': 'alert_ids list is required'}), 400
            try:
                alert_ids = [int(x) for x in alert_ids][:1000]
            except (TypeError, ValueError):
                return jsonify({'error': 'alert_ids must be integers'}), 400
            query = query.filter(Alert.id.in_(alert_ids))
            criteria_used.append(f"ids: {len(alert_ids)} selected")

        # Filter by alert type
        if 'alert_type' in data:
            alert_types = data['alert_type']
            if isinstance(alert_types, str):
                alert_types = [alert_types]
            query = query.filter(Alert.alert_type.in_(alert_types))
            criteria_used.append(f"type: {', '.join(alert_types)}")

        # Filter by resolved status
        if 'resolved' in data:
            resolved_status = data['resolved']
            query = query.filter(Alert.resolved == resolved_status)
            criteria_used.append(f"resolved: {resolved_status}")

        # Filter by severity
        if 'severity' in data:
            severities = data['severity']
            if isinstance(severities, str):
                severities = [severities]
            query = query.filter(Alert.severity.in_(severities))
            criteria_used.append(f"severity: {', '.join(severities)}")

        # No recognised criterion would leave the query unfiltered and delete every alert;
        # that is what /alerts/delete-all (with its confirmation) is for.
        if not criteria_used:
            return jsonify({
                'error': 'At least one of alert_ids, alert_type, resolved or severity is required'
            }), 400

        # Get count and summary before deletion
        alerts_to_delete = query.all()
        delete_count = len(alerts_to_delete)

        if delete_count == 0:
            return jsonify({
                'message': 'No alerts match the specified criteria',
                'deleted_count': 0,
                'criteria': criteria_used
            })

        # Generate summary
        summary = {}
        for alert in alerts_to_delete:
            key = f"{alert.alert_type}_{alert.severity}"
            summary[key] = summary.get(key, 0) + 1

        # Delete matching alerts
        query.delete(synchronize_session=False)
        db.session.commit()

        # Pause alert generation proportional to deletion count
        pause_minutes = min(10, max(2, delete_count // 20))
        from flask import current_app
        if hasattr(current_app, 'alert_manager'):
            current_app.alert_manager.set_alert_pause(pause_minutes)

        return jsonify({
            'message': f'Successfully deleted {delete_count} alerts matching criteria',
            'deleted_count': delete_count,
            'criteria': criteria_used,
            'summary': summary,
            'alert_generation_paused': f'{pause_minutes} minutes'
        })

    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500


# ---------------------------------------------------------------------------
# Bandwidth: host interface throughput (InterfaceBandwidth). Response keys are
# kept compatible with the analytics page; "devices" now means interfaces.
# ---------------------------------------------------------------------------

def _bandwidth_window_args(max_hours=168):
    hours = request.args.get('hours', default=24, type=int)
    hours = max(1, min(hours, max_hours))
    interface = request.args.get('interface', type=str)
    return hours, interface, datetime.utcnow() - timedelta(hours=hours)


def _bandwidth_base_query(cutoff, interface):
    q = InterfaceBandwidth.query.filter(InterfaceBandwidth.timestamp >= cutoff)
    if interface:
        q = q.filter(InterfaceBandwidth.interface == interface)
    return q


@monitoring_bp.route('/bandwidth/timeline', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_bandwidth_timeline():
    """Bucket interface throughput samples into UTC intervals for charts."""
    try:
        hours, interface, cutoff = _bandwidth_window_args()
        interval = request.args.get('interval', default='hour')
        bucket_minutes = {'5min': 5, '15min': 15, '30min': 30}.get(interval, 60)
        rows = _bandwidth_base_query(cutoff, interface).order_by(InterfaceBandwidth.timestamp).all()

        buckets = {}
        for r in rows:
            minute = int(r.timestamp.replace(tzinfo=timezone.utc).timestamp() // 60)
            key = (minute // bucket_minutes) * bucket_minutes
            b = buckets.setdefault(key, {'in': [], 'out': [], 'bytes_in': 0, 'bytes_out': 0, 'n': 0})
            b['in'].append(r.mbps_in or 0)
            b['out'].append(r.mbps_out or 0)
            b['bytes_in'] += r.bytes_in or 0
            b['bytes_out'] += r.bytes_out or 0
            b['n'] += 1

        timeline = []
        for key in sorted(buckets):
            b = buckets[key]
            timeline.append({
                'timestamp': datetime.fromtimestamp(key * 60, tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),
                'avg_bandwidth_in_mbps': sum(b['in']) / len(b['in']),
                'avg_bandwidth_out_mbps': sum(b['out']) / len(b['out']),
                'peak_bandwidth_in_mbps': max(b['in']),
                'peak_bandwidth_out_mbps': max(b['out']),
                'total_bytes_in': b['bytes_in'],
                'total_bytes_out': b['bytes_out'],
                'sample_count': b['n'],
            })
        return jsonify({'timeline': timeline, 'count': len(timeline), 'interval': interval,
                        'hours': hours, 'interface': interface})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@monitoring_bp.route('/bandwidth/summary', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_bandwidth_summary():
    """Aggregate host throughput over the window, plus per-interface totals."""
    try:
        hours, interface, cutoff = _bandwidth_window_args()
        q = _bandwidth_base_query(cutoff, interface)
        agg = q.with_entities(
            func.coalesce(func.sum(InterfaceBandwidth.bytes_in), 0),
            func.coalesce(func.sum(InterfaceBandwidth.bytes_out), 0),
            func.avg(InterfaceBandwidth.mbps_in),
            func.avg(InterfaceBandwidth.mbps_out),
            func.max(InterfaceBandwidth.mbps_in + InterfaceBandwidth.mbps_out),
            func.count(func.distinct(InterfaceBandwidth.interface)),
            func.count(InterfaceBandwidth.id),
        ).one()

        per_iface = (q.with_entities(
            InterfaceBandwidth.interface,
            func.sum(InterfaceBandwidth.bytes_in + InterfaceBandwidth.bytes_out),
            func.avg(InterfaceBandwidth.mbps_in + InterfaceBandwidth.mbps_out),
            func.max(InterfaceBandwidth.mbps_in + InterfaceBandwidth.mbps_out),
        ).group_by(InterfaceBandwidth.interface).order_by(func.sum(InterfaceBandwidth.bytes_in + InterfaceBandwidth.bytes_out).desc()).all())

        recent = (_bandwidth_base_query(datetime.utcnow() - timedelta(minutes=10), interface)
                  .with_entities(func.avg(InterfaceBandwidth.mbps_in), func.avg(InterfaceBandwidth.mbps_out)).one())

        gb = 1024 ** 3
        r2 = lambda v: round(v or 0, 2)
        return jsonify({
            'period_hours': hours,
            'source': 'host_interface_counters',
            'total_data': {'total_gb_in': round(agg[0] / gb, 2), 'total_gb_out': round(agg[1] / gb, 2),
                           'total_gb': round((agg[0] + agg[1]) / gb, 2)},
            'average_bandwidth': {'avg_in_mbps': r2(agg[2]), 'avg_out_mbps': r2(agg[3]),
                                  'avg_total_mbps': r2((agg[2] or 0) + (agg[3] or 0))},
            'peak_bandwidth': {'peak_total_mbps': r2(agg[4])},
            'current_bandwidth': {'current_in_mbps': r2(recent[0]), 'current_out_mbps': r2(recent[1]),
                                  'current_total_mbps': r2((recent[0] or 0) + (recent[1] or 0))},
            'statistics': {'active_interfaces': agg[5] or 0, 'total_measurements': agg[6] or 0},
            'top_consumers': [{'interface': name, 'device_name': name, 'ip_address': 'host interface',
                               'total_gb': round((total or 0) / gb, 2), 'avg_mbps': r2(avg), 'peak_mbps': r2(peak)}
                              for name, total, avg, peak in per_iface],
            'timestamp': datetime.utcnow().isoformat() + 'Z',
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@monitoring_bp.route('/bandwidth/devices', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_device_bandwidth_rankings():
    """Per-interface ranking (kept at this URL for the analytics page)."""
    try:
        hours, interface, cutoff = _bandwidth_window_args()
        limit = max(1, min(request.args.get('limit', default=20, type=int), 100))
        rows = (_bandwidth_base_query(cutoff, interface).with_entities(
            InterfaceBandwidth.interface,
            func.sum(InterfaceBandwidth.bytes_in), func.sum(InterfaceBandwidth.bytes_out),
            func.avg(InterfaceBandwidth.mbps_in), func.avg(InterfaceBandwidth.mbps_out),
            func.max(InterfaceBandwidth.mbps_in), func.max(InterfaceBandwidth.mbps_out),
            func.count(InterfaceBandwidth.id),
        ).group_by(InterfaceBandwidth.interface)
         .order_by((func.sum(InterfaceBandwidth.bytes_in) + func.sum(InterfaceBandwidth.bytes_out)).desc())
         .limit(limit).all())

        gb = 1024 ** 3
        r2 = lambda v: round(v or 0, 2)
        devices = []
        for name, bin_, bout, ain, aout, pin, pout, n in rows:
            devices.append({
                'interface': name, 'device_name': name, 'ip_address': 'host interface',
                'bandwidth_stats': {
                    'total_gb_in': round((bin_ or 0) / gb, 2), 'total_gb_out': round((bout or 0) / gb, 2),
                    'total_gb': round(((bin_ or 0) + (bout or 0)) / gb, 2),
                    'avg_in_mbps': r2(ain), 'avg_out_mbps': r2(aout), 'avg_total_mbps': r2((ain or 0) + (aout or 0)),
                    'peak_in_mbps': r2(pin), 'peak_out_mbps': r2(pout), 'peak_total_mbps': r2((pin or 0) + (pout or 0)),
                    'measurement_count': n or 0,
                },
            })
        return jsonify({'devices': devices, 'count': len(devices), 'period_hours': hours,
                        'source': 'host_interface_counters', 'timestamp': datetime.utcnow().isoformat() + 'Z'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@monitoring_bp.route('/alerts/bulk-acknowledge', methods=['POST'])
@create_endpoint_limiter('bulk')
def bulk_acknowledge_alerts():
    """Acknowledge the alerts listed in alert_ids."""
    try:
        data = request.get_json(silent=True) or {}
        alert_ids = data.get('alert_ids')
        if not isinstance(alert_ids, list) or not alert_ids:
            return jsonify({'error': 'alert_ids list is required'}), 400
        try:
            alert_ids = [int(x) for x in alert_ids][:1000]
        except (TypeError, ValueError):
            return jsonify({'error': 'alert_ids must be integers'}), 400
        acknowledged_by = data.get('acknowledged_by', 'bulk_operation')
        acknowledged_count = Alert.query.filter(Alert.id.in_(alert_ids), Alert.acknowledged == False).update(
            {'acknowledged': True, 'acknowledged_at': datetime.utcnow(), 'acknowledged_by': acknowledged_by},
            synchronize_session=False,
        )
        db.session.commit()
        _emit_alerts_changed('acknowledged', acknowledged_count)
        return jsonify({
            'success': True,
            'message': f'Acknowledged {acknowledged_count} alerts',
            'acknowledged_count': acknowledged_count,
            'requested_count': len(alert_ids)
        })

    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

@monitoring_bp.route('/alerts/bulk-resolve', methods=['POST'])
@create_endpoint_limiter('bulk')
def bulk_resolve_alerts():
    """Resolve the alerts listed in alert_ids."""
    try:
        data = request.get_json(silent=True) or {}
        alert_ids = data.get('alert_ids')
        if not isinstance(alert_ids, list) or not alert_ids:
            return jsonify({'error': 'alert_ids list is required'}), 400
        try:
            alert_ids = [int(x) for x in alert_ids][:1000]
        except (TypeError, ValueError):
            return jsonify({'error': 'alert_ids must be integers'}), 400
        resolved_count = Alert.query.filter(Alert.id.in_(alert_ids), Alert.resolved == False).update(
            {'resolved': True, 'resolved_at': datetime.utcnow()},
            synchronize_session=False,
        )
        db.session.commit()
        _emit_alerts_changed('resolved', resolved_count)
        return jsonify({
            'success': True,
            'message': f'Resolved {resolved_count} alerts',
            'resolved_count': resolved_count,
            'requested_count': len(alert_ids)
        })

    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

@monitoring_bp.route('/alerts/suppressions', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_alert_suppressions():
    """Get all alert suppression rules"""
    try:
        from models import AlertSuppression

        suppressions = AlertSuppression.query.order_by(AlertSuppression.created_at.desc()).all()

        return jsonify({
            'success': True,
            'suppressions': [suppression.to_dict() for suppression in suppressions],
            'count': len(suppressions)
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@monitoring_bp.route('/alerts/suppressions', methods=['POST'])
@create_endpoint_limiter('strict')
def create_alert_suppression():
    """Create a new alert suppression rule"""
    try:
        from models import AlertSuppression

        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400

        if not data.get('name'):
            return jsonify({'error': 'Name is required'}), 400

        # Parse datetime fields if provided
        start_time = None
        end_time = None

        if data.get('start_time'):
            try:
                start_time = datetime.fromisoformat(data['start_time'].replace('Z', '+00:00')).replace(tzinfo=None)
            except ValueError:
                return jsonify({'error': 'Invalid start_time format. Use ISO format.'}), 400

        if data.get('end_time'):
            try:
                end_time = datetime.fromisoformat(data['end_time'].replace('Z', '+00:00')).replace(tzinfo=None)
            except ValueError:
                return jsonify({'error': 'Invalid end_time format. Use ISO format.'}), 400

        suppression = AlertSuppression(
            name=data['name'],
            description=data.get('description', ''),
            enabled=data.get('enabled', True),
            device_id=data.get('device_id'),
            alert_type=data.get('alert_type'),
            severity=data.get('severity'),
            start_time=start_time,
            end_time=end_time,
            daily_start_hour=data.get('daily_start_hour'),
            daily_end_hour=data.get('daily_end_hour'),
            suppression_type=data.get('suppression_type', 'silence'),
            priority_reduction=data.get('priority_reduction', 0),
            delay_minutes=data.get('delay_minutes', 0),
            created_by=data.get('created_by', 'api_user')
        )

        db.session.add(suppression)
        db.session.commit()

        return jsonify({
            'success': True,
            'message': 'Alert suppression rule created successfully',
            'suppression': suppression.to_dict()
        })

    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

@monitoring_bp.route('/alerts/suppressions/<int:suppression_id>', methods=['PUT'])
@create_endpoint_limiter('strict')
def update_alert_suppression(suppression_id):
    """Update an alert suppression rule"""
    try:
        from models import AlertSuppression

        suppression = AlertSuppression.query.get(suppression_id)
        if not suppression:
            return jsonify({'error': 'Suppression rule not found'}), 404

        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400

        # Update fields
        if 'name' in data:
            suppression.name = data['name']
        if 'description' in data:
            suppression.description = data['description']
        if 'enabled' in data:
            suppression.enabled = data['enabled']
        if 'device_id' in data:
            suppression.device_id = data['device_id']
        if 'alert_type' in data:
            suppression.alert_type = data['alert_type']
        if 'severity' in data:
            suppression.severity = data['severity']
        if 'suppression_type' in data:
            suppression.suppression_type = data['suppression_type']
        if 'priority_reduction' in data:
            suppression.priority_reduction = data['priority_reduction']
        if 'delay_minutes' in data:
            suppression.delay_minutes = data['delay_minutes']
        if 'daily_start_hour' in data:
            suppression.daily_start_hour = data['daily_start_hour']
        if 'daily_end_hour' in data:
            suppression.daily_end_hour = data['daily_end_hour']

        # Handle datetime fields
        if 'start_time' in data:
            if data['start_time']:
                try:
                    suppression.start_time = datetime.fromisoformat(data['start_time'].replace('Z', '+00:00')).replace(tzinfo=None)
                except ValueError:
                    return jsonify({'error': 'Invalid start_time format. Use ISO format.'}), 400
            else:
                suppression.start_time = None

        if 'end_time' in data:
            if data['end_time']:
                try:
                    suppression.end_time = datetime.fromisoformat(data['end_time'].replace('Z', '+00:00')).replace(tzinfo=None)
                except ValueError:
                    return jsonify({'error': 'Invalid end_time format. Use ISO format.'}), 400
            else:
                suppression.end_time = None

        suppression.updated_at = datetime.utcnow()
        db.session.commit()

        return jsonify({
            'success': True,
            'message': 'Alert suppression rule updated successfully',
            'suppression': suppression.to_dict()
        })

    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

@monitoring_bp.route('/alerts/suppressions/<int:suppression_id>', methods=['DELETE'])
@create_endpoint_limiter('strict')
def delete_alert_suppression(suppression_id):
    """Delete an alert suppression rule"""
    try:
        from models import AlertSuppression

        suppression = AlertSuppression.query.get(suppression_id)
        if not suppression:
            return jsonify({'error': 'Suppression rule not found'}), 404

        db.session.delete(suppression)
        db.session.commit()

        return jsonify({
            'success': True,
            'message': 'Alert suppression rule deleted successfully'
        })

    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500


@monitoring_bp.route('/wan', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_wan_status():
    """Current reachability and probe quality, with availability and samples over ?hours= (24)."""
    try:
        hours = max(1, min(request.args.get('hours', default=24, type=int) or 24, 24 * 30))
        wan = getattr(current_app, 'wan_monitor', None)
        if wan is None:
            return jsonify({'error': 'WAN monitor not available'}), 503
        return jsonify(wan.status(hours))
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@monitoring_bp.route('/service-checks', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_service_checks():
    """Current service check configuration and the latest background results."""
    return jsonify(current_app.wan_monitor.service_checks.snapshot())


def _named_service_settings(data):
    if not isinstance(data, list) or len(data) > MAX_NAMED_MONITORS:
        raise ValidationError(f'Provide at most {MAX_NAMED_MONITORS} named monitors.', field='monitors')

    existing = {row['id']: row for row in stored_monitors(Configuration.get_value(MONITORS_KEY, '[]')) or []}
    network_range = current_network_range()
    rows, ids, names = [], set(), set()
    for index, monitor in enumerate(data):
        field = f'monitors.{index}'
        if not isinstance(monitor, dict):
            raise ValidationError('Provide the monitor as an object.', field=field)
        monitor_id = monitor.get('id')
        if monitor_id is not None and (not isinstance(monitor_id, str) or monitor_id not in existing or monitor_id in ids):
            raise ValidationError('Monitor ID is unknown or appears more than once.', field=field + '.id')
        previous = existing.get(monitor_id)
        kind = monitor.get('kind')
        name = monitor.get('name')
        target = monitor.get('target')
        enabled = monitor.get('enabled', True)
        if kind not in ('dns', 'http'):
            raise ValidationError('Choose DNS or HTTP.', field=field + '.kind')
        if not isinstance(name, str) or not 0 < len(name.strip()) <= MONITOR_NAME_LIMIT or not name.strip().isprintable():
            raise ValidationError(f'Enter a name up to {MONITOR_NAME_LIMIT} characters.', field=field + '.name')
        name = name.strip()
        if name.casefold() in names:
            raise ValidationError('Use a distinct name for each monitor.', field=field + '.name')
        if not isinstance(enabled, bool):
            raise ValidationError('Choose whether the monitor is enabled.', field=field + '.enabled')
        if not isinstance(target, str) or not target.strip():
            raise ValidationError('Enter a service target.', field=field + '.target')
        target = target.strip()
        if kind == 'dns':
            if not valid_dns_name(target):
                raise ValidationError(DNS_NAME_ERROR, field=field + '.target')
            target = target.removesuffix('.').lower()
        unchanged = previous and previous['kind'] == kind and previous['target'] == target
        if kind == 'http' and (not unchanged or (enabled and not previous['enabled'])):
            problem = lan_service_url_problem(target, network_range)
            if problem:
                raise ValidationError(problem, field=field + '.target')

        monitor_id = monitor_id or uuid4().hex
        rows.append({'id': monitor_id, 'name': name, 'kind': kind, 'target': target, 'enabled': enabled,
                     'revision': previous['revision'] if unchanged else uuid4().hex})
        ids.add(monitor_id)
        names.add(name.casefold())
    return json.dumps(rows, ensure_ascii=False, separators=(',', ':'))


@monitoring_bp.route('/service-checks', methods=['PUT'])
@create_endpoint_limiter('strict')
@handle_errors()
def update_service_checks():
    """Save legacy settings or replace the named monitor list."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not ({'dns_name', 'http_url', 'monitors'} & data.keys()):
        raise ValidationError('Provide dns_name, http_url or monitors.')

    changes = []
    if 'dns_name' in data:
        name = data['dns_name']
        name = name.strip() if isinstance(name, str) else name
        if not valid_dns_name(name):
            raise ValidationError(DNS_NAME_ERROR, field='dns_name')
        changes.append(('dns_name', DNS_KEY, name.removesuffix('.').lower(), 'DNS check hostname'))
    if 'http_url' in data:
        url = data['http_url']
        url = url.strip() if isinstance(url, str) else url
        problem = url != '' and lan_service_url_problem(url, current_network_range())
        if problem:
            raise ValidationError(problem, field='http_url')
        changes.append(('http_url', HTTP_KEY, url, 'Optional LAN HTTP check URL'))
    if 'monitors' in data:
        changes.append(('monitors', MONITORS_KEY, _named_service_settings(data['monitors']), 'Named service monitors'))

    updated_fields = []
    for field, key, value, description in changes:
        success, _ = _set(key, value, description)
        if not success:
            raise DatabaseError('Could not save the service check setting.', operation='update_service_checks',
                                details={'field': field, 'updated_fields': updated_fields})
        updated_fields.append(field)
    return jsonify(current_app.wan_monitor.service_checks.snapshot())


def _incident_window():
    hours = max(1, min(request.args.get('hours', default=24, type=int) or 24, 720))
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    incident = None
    since, last = now - timedelta(days=30), now
    if 'incident' in request.args:
        alert_id = request.args.get('incident', type=int)
        if alert_id is None or not (0 < alert_id < 2**63):
            raise ValidationError('incident must be a positive alert ID.', field='incident')
        alert = db.session.get(Alert, alert_id)
        if alert is None or alert.alert_type not in ('gateway_down', 'wan_down') or alert.created_at is None:
            raise ResourceNotFoundError('Connection incident', alert_id)
        started = alert.created_at
        ended = alert.resolved_at if alert.resolved else None
        context = timedelta(minutes=15)
        since = started - context
        last = min(now, since + timedelta(days=30), (max(started, ended) + context) if ended else now)
        incident = {'id': alert.id, 'type': alert.alert_type, 'started_at': started.isoformat() + 'Z',
                    'ended_at': ended.isoformat() + 'Z' if ended else None,
                    'status': 'resolved' if alert.resolved else 'ongoing'}
    raw = request.args.get('through')
    through = last
    if raw is not None:
        try:
            if len(raw) > 64:
                raise ValueError
            parsed = datetime.fromisoformat(raw)
            if parsed.tzinfo is None:
                raise ValueError
            through = parsed.astimezone(timezone.utc).replace(tzinfo=None)
            if not (since <= through <= last):
                raise ValueError
        except (ValueError, OverflowError):
            raise ValidationError('through must be a timestamp with a timezone inside the evidence window.',
                                  field='through') from None
    return (since if incident else through - timedelta(hours=hours)), through, incident


@monitoring_bp.route('/incidents', methods=['GET'])
@create_endpoint_limiter('relaxed')
@handle_errors()
def get_connection_incidents():
    """Summarize recorded connection checks for a rolling period or a selected network alert (?incident=ID)."""
    return jsonify(connection_history(*_incident_window()))


@monitoring_bp.route('/incidents.csv', methods=['GET'])
@create_endpoint_limiter('strict')
@handle_errors()
def export_connection_evidence():
    """Download individual probe samples with UTC times and without service URLs."""
    since, through, _ = _incident_window()
    return Response(connection_history_csv(since, through), mimetype='text/csv', headers={
        'Content-Disposition': f'attachment; filename="homenetmon-connection-{through.date()}.csv"',
        'Cache-Control': 'no-store',
    })


@monitoring_bp.route('/overview', methods=['GET'])
@create_endpoint_limiter('relaxed')
@handle_errors()
def get_overview_activity():
    """Return actionable alert groups and changes since an ISO timestamp (default 24 hours, max 30 days)."""
    as_of = datetime.now(timezone.utc).replace(tzinfo=None)
    raw_since = request.args.get('since')
    since = as_of - timedelta(days=1)
    if raw_since is not None:
        try:
            if len(raw_since) > 64:
                raise ValueError
            parsed = datetime.fromisoformat(raw_since)
            if parsed.tzinfo is None:
                raise ValueError
            since = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        except (OverflowError, ValueError):
            raise ValidationError('since must be an ISO timestamp with a timezone', field='since') from None
        if since > as_of:
            raise ValidationError('since must be at or before the current time', field='since')

    oldest = as_of - timedelta(days=30)
    capped = since < oldest
    since = max(oldest, since)
    return jsonify({
        'as_of': as_of.isoformat() + 'Z',
        'since': since.isoformat() + 'Z',
        'capped': capped,
        **active_overview(as_of=as_of),
        'changes': recent_overview_changes(since, as_of),
    })


@monitoring_bp.route('/summary', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_monitoring_summary():
    """Get comprehensive monitoring summary for high-level dashboard"""
    try:
        from models import MonitoringData, db
        from sqlalchemy import func
        from datetime import datetime, timedelta

        from services.device_counts import summarize
        counts = summarize()
        network_range = counts['network_range']
        total_devices = counts['total_devices']
        devices_up = counts['devices_up']
        devices_down = counts['devices_down']
        devices_unknown = counts['devices_unknown']
        active_alerts = counts['active_alerts']

        # Calculate average response time from recent monitoring data
        one_hour_ago = datetime.utcnow() - timedelta(hours=1)
        avg_response_time = db.session.query(func.avg(MonitoringData.response_time)).filter(
            MonitoringData.timestamp >= one_hour_ago,
            MonitoringData.response_time != 0,
        ).scalar() or 0

        # Network uptime = share of monitored (pinged) devices currently up
        network_uptime = "0.0%"
        if counts['monitored_devices'] > 0:
            network_uptime = f"{(devices_up / counts['monitored_devices']) * 100:.1f}%"

        return jsonify({
            'total_devices': total_devices,
            'monitored_devices': counts['monitored_devices'],
            'devices_up': devices_up,
            'devices_down': devices_down,
            'devices_unknown': devices_unknown,
            'active_alerts': active_alerts,
            'critical_devices': counts['critical_devices'],
            'critical_devices_up': counts['critical_devices_up'],
            'critical_devices_paused': counts['critical_devices_paused'],
            'critical_attention': counts['critical_attention'],
            'avg_response_time': round(avg_response_time, 2),
            'network_uptime': network_uptime,
            'network_range': network_range,
            'timestamp': datetime.utcnow().isoformat() + 'Z'
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500
