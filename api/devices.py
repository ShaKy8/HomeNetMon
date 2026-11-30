import csv
import io
import logging

import ipaddress
from flask import Blueprint, current_app, jsonify, request, Response
from datetime import datetime, timedelta, timezone

from api.rate_limited_endpoints import create_endpoint_limiter
from core.error_handler import handle_errors, ValidationError, ResourceNotFoundError, DatabaseError
from core.validators import InputValidator, validate_request
from models import db, Device, MonitoringData, Alert, DeviceIpHistory, device_availability_expectation
from monitoring.monitor import DeviceMonitor
from services.discovery_history import recent_discovery
from services.pagination import paginator, create_pagination_response
from services.ping_history import device_history_hours
from services.query_cache import get_cached_device_list, invalidate_device_cache
from sqlalchemy import case
from sqlalchemy.exc import SQLAlchemyError

logger = logging.getLogger(__name__)

devices_bp = Blueprint('devices', __name__)


def _ip_sort_key(device_dict):
    """Order by numeric IP; devices without an address (reassigned by DHCP) sort last."""
    ip = device_dict.get('ip_address')
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except (ValueError, TypeError):
        return (1, 0)


def _maintenance_deadline(value):
    if value is None:
        return None
    try:
        if not isinstance(value, str) or len(value) > 64:
            raise ValueError
        deadline = datetime.fromisoformat(value)
        if deadline.tzinfo is None:
            raise ValueError
        deadline = deadline.astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError):
        raise ValidationError('Maintenance end must be an ISO timestamp with a timezone or null',
                              field='maintenance_until') from None
    now = datetime.utcnow()
    if not now < deadline <= now + timedelta(days=7):
        raise ValidationError('Maintenance must end in the next 7 days', field='maintenance_until')
    return deadline


@devices_bp.route('', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_devices():
    """Get all devices with optional filtering - ULTRA-CACHED VERSION"""

    try:
        # Validate and sanitize query parameters
        group = InputValidator.sanitize_string(request.args.get('group', ''), max_length=100)
        device_type = InputValidator.validate_device_type(request.args.get('type', ''))
        status = request.args.get('status', '')
        if status and status not in ['up', 'down', 'warning', 'unknown']:
            status = None
        monitored_only = InputValidator.validate_boolean(request.args.get('monitored', 'false'))
        network_filter = InputValidator.validate_boolean(request.args.get('network_filter', 'false'))  # Changed default to false

        # PERFORMANCE OPTIMIZATION: Use cached device list for massive speed improvement
        try:
            devices_data = get_cached_device_list(current_app.app_context)
            logger.debug(f"get_devices: {len(devices_data)} devices from the cache")
        except Exception as e:
            logger.warning(f"Cache failed, falling back to database query: {e}")
            # Fallback to original query if cache fails
            return get_devices_fallback(group, device_type, status, monitored_only, network_filter)

        # Apply client-side filtering to cached data (much faster than DB queries)
        filtered_devices = devices_data

        # Apply network range filtering if requested
        if network_filter:
            from api.monitoring import is_device_in_network_range, get_current_network_range
            network_range = get_current_network_range()
            filtered_devices = [d for d in filtered_devices if is_device_in_network_range(d['ip_address'], network_range)]

        if group:
            filtered_devices = [d for d in filtered_devices if d.get('device_group') == group]

        if device_type:
            filtered_devices = [d for d in filtered_devices if d.get('device_type') == device_type]

        if monitored_only:
            filtered_devices = [d for d in filtered_devices if d.get('is_monitored')]

        if status:
            filtered_devices = [d for d in filtered_devices if d.get('status') == status]

        logger.debug(f"After filtering: {len(filtered_devices)} devices (network_filter={network_filter}, group={group}, type={device_type}, status={status}, monitored={monitored_only}) ===")

        # Sort by IP address (cached data might not be sorted)
        try:
            import ipaddress
            filtered_devices.sort(key=_ip_sort_key)
        except:
            # Fallback to string sorting if IP parsing fails
            filtered_devices.sort(key=lambda x: (x.get('ip_address') is None, x.get('ip_address') or ''))

        # Only apply pagination if explicitly requested
        if 'page' in request.args or 'per_page' in request.args:
            # Apply pagination to cached results
            page, per_page = paginator.get_request_pagination()
            total = len(filtered_devices)
            start = (page - 1) * per_page
            end = start + per_page
            paginated_devices = filtered_devices[start:end]

            # Calculate pagination metadata
            import math
            pages = math.ceil(total / per_page)

            response = {
                'success': True,
                'devices': paginated_devices,
                'pagination': {
                    'page': page,
                    'per_page': per_page,
                    'total': total,
                    'pages': pages,
                    'has_prev': page > 1,
                    'has_next': page < pages
                },
                'cached': True  # Indicate this response was cached
            }
        else:
            # No pagination - return all devices (for main dashboard compatibility)
            response = {
                'success': True,
                'devices': filtered_devices,
                'total': len(filtered_devices),
                'cached': True  # Indicate this response was cached
            }

        # Maintenance expiry can fall inside the device-list cache's lifetime.
        now = datetime.utcnow()
        response['devices'] = [
            {**row, 'availability_expectation': device_availability_expectation(
                row['may_sleep'], datetime.fromisoformat(row['maintenance_until'].removesuffix('Z')), at=now)}
            if row.get('availability_expectation') == 'maintenance' else row
            for row in response['devices']
        ]
        return jsonify(response)

    except Exception as e:
        logger.error(f"Error in cached get_devices: {e}")
        # Fallback to non-cached version
        return get_devices_fallback(
            request.args.get('group'),
            request.args.get('type'),
            request.args.get('status'),
            request.args.get('monitored', 'false').lower() == 'true',
            request.args.get('network_filter', 'false').lower() == 'true'  # Changed default to false to match primary path
        )

def get_devices_fallback(group=None, device_type=None, status=None, monitored_only=False, network_filter=False):
    """Fallback method for device retrieval when cache fails - N+1 OPTIMIZED"""
    try:
        # Build query
        query = Device.query

        # Apply network range filtering if requested
        if network_filter:
            from api.monitoring import filter_devices_by_network_range
            query = filter_devices_by_network_range(query)

        if group:
            query = query.filter(Device.device_group == group)

        if device_type:
            query = query.filter(Device.device_type == device_type)

        if monitored_only:
            query = query.filter(Device.is_monitored == True)

        # Order query for consistent results
        query = query.order_by(Device.ip_address)

        # Only apply pagination if explicitly requested
        use_pagination = 'page' in request.args or 'per_page' in request.args

        if use_pagination:
            # Get pagination parameters
            page, per_page = paginator.get_request_pagination()

            # Use database pagination for optimal performance
            pagination_result = paginator.paginate_query(
                query,
                page=page,
                per_page=per_page,
                error_out=False
            )

            devices = pagination_result['items']
        else:
            # No pagination - get all devices
            devices = query.all()
            pagination_result = None

        device_ids = [d.id for d in devices]

        if not device_ids:
            if use_pagination and pagination_result:
                return jsonify({
                    'success': True,
                    'devices': [],
                    'pagination': {
                        'page': pagination_result['page'],
                        'per_page': pagination_result['per_page'],
                        'total': pagination_result['total'],
                        'pages': pagination_result['pages'],
                        'has_prev': pagination_result['has_prev'],
                        'has_next': pagination_result['has_next']
                    },
                    'cached': False
                })
            else:
                return jsonify({
                    'success': True,
                    'devices': [],
                    'total': 0,
                    'cached': False
                })

        # N+1 OPTIMIZATION: Use batch query to get all related data in minimal queries
        batch_data = Device.batch_get_device_data(device_ids, include_uptime=False)
        monitoring_lookup = batch_data['monitoring_data']
        alerts_lookup = batch_data['alert_counts']

        # Filter by status if requested (using pre-fetched data for status calculation)
        if status:
            filtered_devices = []
            for device in devices:
                # Calculate status without additional queries
                monitoring_data = monitoring_lookup.get(device.id)
                device_status = 'unknown'
                if device.last_seen:
                    threshold = datetime.utcnow() - timedelta(seconds=900)
                    if device.last_seen >= threshold:
                        if monitoring_data and monitoring_data.response_time is not None:
                            device_status = 'warning' if monitoring_data.response_time > 1000 else 'up'
                        else:
                            device_status = 'up'
                    else:
                        device_status = 'down'
                if device_status == status:
                    filtered_devices.append(device)
            devices = filtered_devices

        # Convert to dict format using fast method
        devices_data = []
        for device in devices:
            monitoring_data = monitoring_lookup.get(device.id)
            alert_count = alerts_lookup.get(device.id, 0)

            device_dict = device.to_dict_fast(
                monitoring_data=monitoring_data,
                alert_count=alert_count,
                uptime_pct=None  # Skip uptime in fallback for speed
            )
            devices_data.append(device_dict)

        # Return response with optional pagination
        if use_pagination and pagination_result:
            return jsonify({
                'success': True,
                'devices': devices_data,
                'pagination': {
                    'page': pagination_result['page'],
                    'per_page': pagination_result['per_page'],
                    'total': pagination_result['total'],
                    'pages': pagination_result['pages'],
                    'has_prev': pagination_result['has_prev'],
                    'has_next': pagination_result['has_next']
                },
                'cached': False
            })
        else:
            return jsonify({
                'success': True,
                'devices': devices_data,
                'total': len(devices_data),
                'cached': False
            })

    except Exception as e:
        logger.error(f"Error in fallback get_devices: {e}")
        return jsonify({'error': str(e)}), 500

@devices_bp.route('/<int:device_id>', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_device(device_id):
    """Get specific device details"""
    try:
        device = Device.query.get_or_404(device_id)

        device_dict = device.to_dict()

        device_dict['uptime_percentage'] = device.uptime_percentage()  # 7-day walk: detail view only

        # Add recent monitoring data (last 24 hours)
        cutoff = datetime.utcnow() - timedelta(hours=24)
        monitoring_data = MonitoringData.query.filter(
            MonitoringData.device_id == device_id,
            MonitoringData.timestamp >= cutoff
        ).order_by(MonitoringData.timestamp.desc()).limit(100).all()

        device_dict['monitoring_history'] = [data.to_dict() for data in monitoring_data]

        # Add recent alerts
        recent_alerts = Alert.query.filter_by(device_id=device_id)\
                                  .order_by(Alert.created_at.desc())\
                                  .limit(10).all()

        device_dict['alerts'] = [alert.to_dict() for alert in recent_alerts]

        # PERFORMANCE OPTIMIZATION: Calculate statistics efficiently using direct SQL
        from sqlalchemy import func

        # Calculate 24h and 7d statistics in batch queries
        now = datetime.utcnow()
        cutoff_24h = now - timedelta(hours=24)
        cutoff_7d = now - timedelta(days=7)

        # Get 24h statistics
        stats_24h_raw = db.session.query(
            func.count(MonitoringData.id).label('total_checks'),
            func.sum(case((MonitoringData.response_time.isnot(None), 1), else_=0)).label('successful_checks'),
            func.avg(MonitoringData.response_time).label('avg_response_time'),
            func.min(MonitoringData.response_time).label('min_response_time'),
            func.max(MonitoringData.response_time).label('max_response_time'),
            func.avg(MonitoringData.packet_loss).label('avg_packet_loss')
        ).filter(
            MonitoringData.device_id == device_id,
            MonitoringData.timestamp >= cutoff_24h
        ).first()

        # Get 7d statistics
        stats_7d_raw = db.session.query(
            func.count(MonitoringData.id).label('total_checks'),
            func.sum(case((MonitoringData.response_time.isnot(None), 1), else_=0)).label('successful_checks'),
            func.avg(MonitoringData.response_time).label('avg_response_time'),
            func.min(MonitoringData.response_time).label('min_response_time'),
            func.max(MonitoringData.response_time).label('max_response_time'),
            func.avg(MonitoringData.packet_loss).label('avg_packet_loss')
        ).filter(
            MonitoringData.device_id == device_id,
            MonitoringData.timestamp >= cutoff_7d
        ).first()

        # Format statistics
        def format_stats(raw_stats):
            if not raw_stats or raw_stats.total_checks == 0:
                return {
                    'total_checks': 0,
                    'successful_checks': 0,
                    'uptime_percentage': 0.0,
                    'avg_response_time': None,
                    'min_response_time': None,
                    'max_response_time': None,
                    'avg_packet_loss': 0.0
                }

            successful = raw_stats.successful_checks or 0
            total = raw_stats.total_checks or 0
            uptime_percentage = (successful / total * 100) if total > 0 else 0.0

            return {
                'total_checks': total,
                'successful_checks': successful,
                'uptime_percentage': round(uptime_percentage, 2),
                'avg_response_time': round(float(raw_stats.avg_response_time), 2) if raw_stats.avg_response_time else None,
                'min_response_time': round(float(raw_stats.min_response_time), 2) if raw_stats.min_response_time else None,
                'max_response_time': round(float(raw_stats.max_response_time), 2) if raw_stats.max_response_time else None,
                'avg_packet_loss': round(float(raw_stats.avg_packet_loss), 2) if raw_stats.avg_packet_loss else 0.0
            }

        device_dict['statistics'] = {
            '24h': format_stats(stats_24h_raw),
            '7d': format_stats(stats_7d_raw)
        }

        return jsonify({
            'success': True,
            'device': device_dict
        })

    except Exception as e:
        if '404 Not Found' in str(e):
            return jsonify({'error': 'Device not found'}), 404
        return jsonify({'error': str(e)}), 500

@devices_bp.route('', methods=['POST'])
@create_endpoint_limiter('strict')
@handle_errors()
def create_device():
    """Create a new device"""
    import ipaddress

    data = request.get_json(silent=True)
    if not data:
        raise ValidationError('Invalid or missing JSON data')

    if 'ip_address' not in data:
        raise ValidationError('IP address is required', field='ip_address')

    # Validate IP address format
    try:
        ipaddress.ip_address(data['ip_address'])
    except ValueError:
        raise ValidationError('Invalid IP address format', field='ip_address', value=data['ip_address'])

    # Check if device already exists
    existing = Device.query.filter_by(ip_address=data['ip_address']).first()
    if existing:
        raise ValidationError('Device with this IP already exists', field='ip_address', value=data['ip_address'])

    mac = None
    if data.get('mac_address'):
        try:
            mac = InputValidator.validate_mac_address(data['mac_address']).lower()
        except ValueError:
            raise ValidationError('Invalid MAC address format', field='mac_address', value=data['mac_address'])
        if Device.query.filter_by(mac_address=mac).first():
            raise ValidationError('Device with this MAC already exists', field='mac_address', value=mac)

    scanner = getattr(current_app, '_scanner', None)
    hostname = (data.get('hostname') or '').strip() or None
    vendor = (data.get('vendor') or '').strip() or None
    if scanner is not None:
        if not hostname:
            hostname = scanner.resolve_hostname(data['ip_address'])
        if not vendor and mac:
            vendor = scanner.get_mac_vendor(mac)
    device_type = (data.get('device_type') or '').strip() or None
    if device_type:
        device_type = InputValidator.validate_device_type(device_type)
    if not device_type or device_type == 'unknown':
        from monitoring.device_classifier import classify
        device_type = classify(hostname=hostname, vendor=vendor, mac=mac)

    device = Device(
        ip_address=data['ip_address'],
        mac_address=mac,
        hostname=hostname,
        vendor=vendor,
        custom_name=InputValidator.sanitize_string(data.get('custom_name'), max_length=255) if data.get('custom_name') else None,
        device_type=device_type,
        device_group=InputValidator.sanitize_string(data.get('device_group'), max_length=100) if data.get('device_group') else None,
        room_location=InputValidator.sanitize_string(data.get('room_location'), max_length=100) if data.get('room_location') else None,
        notes=InputValidator.sanitize_string(data.get('notes'), max_length=2000) if data.get('notes') else None,
        tags=Device.normalize_tags(data.get('tags')),
        is_monitored=bool(data.get('is_monitored', True)),
        alert_on_down=None if data.get('alert_on_down') is None else bool(data.get('alert_on_down')),
    )

    db.session.add(device)
    db.session.commit()

    # Invalidate cache after creating new device
    try:
        invalidate_device_cache()
    except Exception:
        pass  # Cache invalidation failure shouldn't break the response

    return jsonify({
        'success': True,
        'device': device.to_dict()
    }), 201

@devices_bp.route('/<int:device_id>', methods=['PUT', 'PATCH'])
@create_endpoint_limiter('strict')
@validate_request(allowed_fields=['ip_address', 'custom_name', 'device_type', 'device_group', 'room_location',
                                  'device_priority', 'is_monitored', 'alert_on_down', 'hostname', 'notes', 'tags',
                                  'critical_override', 'may_sleep', 'maintenance_until'])
@handle_errors()
def update_device(device_id):
    """Update device details with validation"""
    # Validate device_id
    device_id = InputValidator.validate_integer(device_id, min_val=1)
    device = Device.query.get(device_id)
    if not device:
        raise ResourceNotFoundError('Device', device_id)

    data = request.get_json(silent=True)
    if not data:
        raise ValidationError('No data provided')

    # Handle IP address change validation
    if 'ip_address' in data:
        try:
            new_ip = InputValidator.validate_ip_address(data['ip_address'])
        except ValueError as e:
            raise ValidationError(str(e), field='ip_address', value=data['ip_address'])

        # Check if IP already exists on another device
        existing_device = Device.query.filter(
            Device.ip_address == new_ip,
            Device.id != device_id
        ).first()
        if existing_device:
            raise ValidationError('IP address already in use by another device', field='ip_address', value=data['ip_address'])

        device.ip_address = new_ip

    # Update and validate allowed fields
    allowed_fields = ['custom_name', 'device_type', 'device_group', 'room_location', 'device_priority', 'is_monitored',
                      'alert_on_down', 'hostname', 'notes', 'tags', 'critical_override', 'may_sleep', 'maintenance_until']

    for field in allowed_fields:
        if field in data:
            # Validate each field
            if field == 'custom_name':
                value = InputValidator.sanitize_string(data[field], max_length=255)
            elif field == 'device_type':
                value = InputValidator.validate_device_type(data[field])
            elif field == 'device_group':
                value = InputValidator.sanitize_string(data[field], max_length=100)
            elif field == 'room_location':
                value = InputValidator.sanitize_string(data[field], max_length=100) if data[field] else None
            elif field == 'notes':
                value = InputValidator.sanitize_string(data[field], max_length=2000) if data[field] else None
            elif field == 'tags':
                value = Device.normalize_tags(data[field])
            elif field == 'device_priority':
                valid_priorities = ['critical', 'important', 'normal', 'optional']
                if data[field] not in valid_priorities:
                    raise ValidationError(f'device_priority must be one of: {", ".join(valid_priorities)}', field='device_priority', value=data[field])
                value = data[field]
            elif field == 'is_monitored':
                value = InputValidator.validate_boolean(data[field])
            elif field == 'alert_on_down':
                # null = inherit the type default (constants.ALERT_ON_DOWN_BY_TYPE); critical devices always alert
                value = None if data[field] in (None, '', 'inherit') else InputValidator.validate_boolean(data[field])
            elif field == 'critical_override':
                value = data[field]
                if value is not None and not isinstance(value, bool):
                    raise ValidationError('Critical override must be a boolean or null', field=field)
            elif field == 'may_sleep':
                value = data[field]
                if not isinstance(value, bool):
                    raise ValidationError('May sleep must be a boolean', field=field)
            elif field == 'maintenance_until':
                value = _maintenance_deadline(data[field])
            elif field == 'hostname':
                value = InputValidator.validate_hostname(data[field]) if data[field] else None
            else:
                value = data[field]

            setattr(device, field, value)

    device.updated_at = datetime.utcnow()
    db.session.commit()

    # Invalidate cache after update
    try:
        invalidate_device_cache()
    except Exception:
        pass

    return jsonify({
        'success': True,
        'device': device.to_dict()
    })

@devices_bp.route('/<int:device_id>', methods=['DELETE'])
@create_endpoint_limiter('strict')
@handle_errors()
def delete_device(device_id):
    """Delete a device"""
    device = Device.query.get(device_id)
    if not device:
        raise ResourceNotFoundError('Device', device_id)

    db.session.delete(device)
    db.session.commit()

    # Invalidate cache after delete
    try:
        invalidate_device_cache()
    except Exception:
        pass

    return jsonify({
        'success': True,
        'message': 'Device deleted successfully'
    })

@devices_bp.route('/<int:device_id>/history.csv', methods=['GET'])
@create_endpoint_limiter('relaxed')
@handle_errors()
def get_device_history_csv(device_id):
    """Export per-device ping history as CSV.

    Query params:
        days (int, default 30, max 365): how far back to export
        hours (1, 6, 24, 168, or 720): use the Ping history range instead of days
        through (ISO timestamp with offset): pin an hours export to a displayed window
        limit (int): cap on rows, defaults to 100000 for days exports

    The response is a downloadable CSV with one row per monitoring sample:
    timestamp_utc, response_time_ms, packet_loss_pct, success.
    """
    device = Device.query.get(device_id)
    if not device:
        return jsonify({'error': 'Device not found'}), 404

    query = db.session.query(
        MonitoringData.timestamp, MonitoringData.response_time, MonitoringData.packet_loss,
    ).filter_by(device_id=device_id)
    raw_hours = request.args.get('hours')
    raw_through = request.args.get('through')
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    if raw_hours is None:
        if raw_through is not None:
            raise ValidationError('hours is required with through.', field='hours')
        try:
            days = max(1, min(int(request.args.get('days', 30)), 365))
        except (TypeError, ValueError):
            days = 30
        suffix = f'{days}d'
        query = query.filter(MonitoringData.timestamp >= now - timedelta(days=days))
    else:
        hours = device_history_hours(raw_hours)
        through = now
        try:
            if raw_through is not None:
                if len(raw_through) > 64:
                    raise ValueError
                parsed = datetime.fromisoformat(raw_through)
                if parsed.tzinfo is None:
                    raise ValueError
                through = parsed.astimezone(timezone.utc).replace(tzinfo=None)
                if through > now:
                    raise ValueError
            since = through - timedelta(hours=hours)
        except (ValueError, OverflowError):
            raise ValidationError('through must be a valid timestamp with a timezone and no later than now.',
                                  field='through') from None
        suffix = f'{hours}h'
        query = query.filter(MonitoringData.timestamp.between(since, through))

    query = query.order_by(MonitoringData.timestamp, MonitoringData.id)
    if raw_hours is None or 'limit' in request.args:
        try:
            row_limit = max(1, min(int(request.args.get('limit', 100000)), 500000))
        except (TypeError, ValueError):
            row_limit = 100000
        query = query.limit(row_limit)
    rows = query.all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(['timestamp_utc', 'response_time_ms', 'packet_loss_pct', 'success'])
    for r in rows:
        writer.writerow([
            r.timestamp.isoformat() if r.timestamp else '',
            f"{r.response_time:.2f}" if r.response_time is not None else '',
            f"{r.packet_loss:.2f}" if r.packet_loss is not None else '',
            '1' if r.response_time is not None else '0',
        ])

    safe_name = (device.display_name or device.ip_address or f'device-{device_id}').replace('/', '-').replace(' ', '_')
    filename = f"{safe_name}_history_{suffix}.csv"
    return Response(
        buf.getvalue(),
        mimetype='text/csv',
        headers={
            'Content-Disposition': f'attachment; filename="{filename}"',
            'X-Row-Count': str(len(rows)),
        },
    )


@devices_bp.route('/<int:device_id>/ip-history', methods=['GET'])
@create_endpoint_limiter('relaxed')
@handle_errors()
def get_device_ip_history(device_id):
    """Get IP address change history for a device"""
    device = Device.query.get(device_id)
    if not device:
        raise ResourceNotFoundError('Device', device_id)

    # Get IP address change history from database
    history_records = DeviceIpHistory.query.filter_by(device_id=device_id)\
                                          .order_by(DeviceIpHistory.change_detected_at.desc())\
                                          .limit(50).all()

    history_list = [record.to_dict() for record in history_records]

    return jsonify({
        'success': True,
        'device_id': device_id,
        'device_name': device.display_name,
        'current_ip': device.ip_address,
        'mac_address': device.mac_address,
        'ip_history': history_list,
        'total_changes': len(history_list)
    })

@devices_bp.route('/ping-all', methods=['POST'])
@create_endpoint_limiter('intensive')
def ping_all_devices():
    """Ping all monitored devices"""
    import subprocess
    import re
    import ipaddress

    # Get all monitored devices
    devices = Device.query.filter_by(is_monitored=True).all()

    if not devices:
        return jsonify({'error': 'No monitored devices found'}), 404

    results = []

    # Ping each device
    for device in devices:
        # SECURITY: Validate IP address to prevent command injection
        try:
            ipaddress.ip_address(device.ip_address)
        except ValueError:
            logger.warning(f"Invalid IP address format for device {device.id}: {device.ip_address}")
            results.append({
                'device_id': device.id,
                'ip_address': device.ip_address,
                'display_name': device.display_name,
                'response_time': None,
                'success': False,
                'error': 'Invalid IP address format'
            })
            continue

        cmd = ['ping', '-c', '1', '-W', '3', device.ip_address]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5, shell=False)
            success = result.returncode == 0
            response_time = None

            if success:
                time_match = re.search(r'time=([0-9.]+)\s*ms', result.stdout)
                response_time = float(time_match.group(1)) if time_match else 0.0
                device.last_seen = datetime.utcnow()

            results.append({
                'device_id': device.id,
                'ip_address': device.ip_address,
                'display_name': device.display_name,
                'response_time': response_time,
                'success': success
            })

        except subprocess.TimeoutExpired:
            logger.warning(f"Ping timeout for device {device.id}: {device.ip_address}")
            results.append({
                'device_id': device.id,
                'ip_address': device.ip_address,
                'display_name': device.display_name,
                'response_time': None,
                'success': False,
                'error': 'Ping timeout'
            })
        except Exception as e:
            logger.error(f"Ping error for device {device.id}: {e}")
            results.append({
                'device_id': device.id,
                'ip_address': device.ip_address,
                'display_name': device.display_name,
                'response_time': None,
                'success': False,
                'error': str(e)
            })

    # Commit all database updates
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()

    # Calculate summary
    successful = sum(1 for r in results if r['success'])
    total = len(results)

    return jsonify({
        'success': True,
        'devices_pinged': total,
        'results': results,
        'summary': {
            'total_devices': total,
            'successful': successful,
            'failed': total - successful,
            'success_rate': round((successful / total) * 100, 1) if total > 0 else 0
        },
        'timestamp': datetime.utcnow().isoformat() + 'Z'
    })


@devices_bp.route('/types', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_device_types():
    """Get all device types"""
    try:
        types = db.session.query(Device.device_type)\
                         .filter(Device.device_type.isnot(None))\
                         .distinct()\
                         .all()

        type_list = [type_item[0] for type_item in types if type_item[0]]

        return jsonify({
            'success': True,
            'types': sorted(type_list, key=lambda v: (v is None, v or ''))
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@devices_bp.route('/bulk-update', methods=['POST'])
@create_endpoint_limiter('bulk')
@handle_errors()
def bulk_update_devices():
    """Bulk update device properties"""
    data = request.get_json(silent=True)
    if not data:
        raise ValidationError('Invalid or missing JSON data')

    # INPUT VALIDATION: Validate device_ids
    device_ids = data.get('device_ids', [])
    if not device_ids or not isinstance(device_ids, list):
        raise ValidationError('device_ids must be a non-empty list', field='device_ids')

    # INPUT VALIDATION: Ensure device_ids are integers
    try:
        device_ids = [int(did) for did in device_ids if did is not None]
    except (ValueError, TypeError):
        raise ValidationError('All device_ids must be valid integers', field='device_ids')

    if len(device_ids) > 1000:  # Prevent DOS attacks with massive bulk operations
        raise ValidationError('Cannot update more than 1000 devices at once', field='device_ids')

    updates = {}

    # Extract update fields - check both direct fields and nested 'updates' object
    update_source = data.get('updates', data)

    # INPUT VALIDATION: Validate update fields
    if 'is_monitored' in update_source:
        if not isinstance(update_source['is_monitored'], bool):
            raise ValidationError('is_monitored must be a boolean value', field='is_monitored')
        updates['is_monitored'] = update_source['is_monitored']

    if 'device_group' in update_source:
        device_group = update_source['device_group']
        if device_group is not None and not isinstance(device_group, str):
            raise ValidationError('device_group must be a string or null', field='device_group')
        if device_group is not None and len(device_group) > 100:
            raise ValidationError('device_group must be less than 100 characters', field='device_group')
        updates['device_group'] = device_group

    if 'alert_on_down' in update_source:
        alert_on_down = update_source['alert_on_down']
        if alert_on_down is not None and not isinstance(alert_on_down, bool):
            raise ValidationError('alert_on_down must be a boolean or null (inherit)', field='alert_on_down')
        updates['alert_on_down'] = alert_on_down

    if 'device_type' in update_source:
        device_type = update_source['device_type']
        if device_type is not None and not isinstance(device_type, str):
            raise ValidationError('device_type must be a string or null', field='device_type')
        if device_type is not None and len(device_type) > 50:
            raise ValidationError('device_type must be less than 50 characters', field='device_type')
        updates['device_type'] = device_type

    if not updates:
        raise ValidationError('No valid update fields specified')

    # Check which devices exist
    existing_devices = Device.query.filter(Device.id.in_(device_ids)).all()
    existing_device_ids = [d.id for d in existing_devices]
    invalid_device_ids = [did for did in device_ids if did not in existing_device_ids]

    # Perform bulk update on existing devices
    updated_count = Device.query.filter(Device.id.in_(existing_device_ids))\
                              .update(updates, synchronize_session='fetch')

    db.session.commit()

    # Invalidate cache after bulk update
    try:
        invalidate_device_cache()
    except Exception:
        pass

    response_data = {
        'success': True,
        'updated_count': updated_count,
        'message': f'Updated {updated_count} devices'
    }

    # Include errors for invalid device IDs
    if invalid_device_ids:
        response_data['errors'] = [f'Device ID {did} not found' for did in invalid_device_ids]

    return jsonify(response_data)


@devices_bp.route('/<int:device_id>/ping', methods=['POST'])
@create_endpoint_limiter('strict')
@handle_errors()
def ping_single_device(device_id):
    """Trigger ping for a single device"""
    device = Device.query.get(device_id)
    if not device:
        raise ResourceNotFoundError('Device', device_id)

    # Trigger ping via device monitor
    if hasattr(current_app, '_monitor'):
        monitor = current_app._monitor
        if hasattr(monitor, 'queue_immediate_ping'):
            monitor.queue_immediate_ping(device.id)
        elif hasattr(monitor, 'force_monitor_device'):
            monitor.force_monitor_device(device.id)
        elif hasattr(monitor, 'ping_device'):
            monitor.ping_device(device.id)
    else:
        # If no monitor is available in testing, create one for compatibility
        monitor = DeviceMonitor(app=current_app)
        if hasattr(monitor, 'ping_device'):
            monitor.ping_device(device.id)

    return jsonify({
        'success': True,
        'message': f'Ping initiated for {device.display_name}',
        'device_id': device_id
    })


@devices_bp.route('/scan-now', methods=['POST'])  # Add alternative URL to bypass cache
@create_endpoint_limiter('critical')
@handle_errors()
def scan_network():
    """Trigger a manual network scan with progress updates"""
    from core.error_handler import ExternalServiceError

    logger.info(f"Network scan triggered via {request.method} {request.path}")
    scanner = getattr(current_app, '_scanner', None)
    if not scanner:
        raise ExternalServiceError('Network scanner', 'Scanner not available')

    scan = scanner.scan_network(background=True)
    if not scan:
        return jsonify({
            'success': False,
            'message': 'Scan already in progress',
            'scan_in_progress': True,
            'scan': scanner.scan_status(),
        }), 409

    return jsonify({
        'success': True,
        'message': 'Network scan started',
        'estimated_duration': None,
        'scan_id': scan['scan_id'],
        'scan': scan,
    }), 200


@devices_bp.route('/reclassify', methods=['POST'])
@create_endpoint_limiter('strict')
def reclassify_devices():
    """Re-run device type classification. Body {"all": true} redoes every auto-classified
    device; default is only devices still typed 'unknown'. User-set types on the device page
    are kept because they are never 'unknown'."""
    try:
        data = request.get_json(silent=True) or {}
        scanner = getattr(current_app, '_scanner', None)
        if scanner is None:
            return jsonify({'error': 'Scanner not available'}), 503
        device_ids = data.get('device_ids')
        if device_ids is not None:
            if not isinstance(device_ids, list) or not all(isinstance(i, int) for i in device_ids) or len(device_ids) > 500:
                return jsonify({'error': 'device_ids must be a list of up to 500 integers'}), 400
        result = scanner.reclassify(include_all=bool(data.get('all')), device_ids=device_ids)
        try:
            invalidate_device_cache()
        except Exception:
            pass
        return jsonify({
            'success': True,
            'checked': result['checked'],
            'changed': result['changed'],
            'changes': [{'id': i, 'old': o, 'new': n} for i, o, n in result['changes']],
            'by_type': result['by_type'],
            'message': f"Reclassified {result['changed']} device(s)",
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@devices_bp.route('/scan-status', methods=['GET'])
@create_endpoint_limiter('relaxed')
@handle_errors()
def get_scan_status():
    """Get device discovery status, recent outcomes, and measured scan timing."""
    # Get scanner instance from app
    scanner = current_app._scanner if hasattr(current_app, '_scanner') else None

    if not scanner:
        return jsonify({
            'scan_in_progress': False,
            'scan': None,
            'message': 'Scanner not available'
        }), 200

    try:
        history = recent_discovery()
    except SQLAlchemyError:
        db.session.rollback()
        logger.exception('Could not read discovery history')
        history = {}
    scan = scanner.scan_status()
    runs = history.get('recent_runs')
    if runs and (scan is None or scan['scan_id'] == runs[0]['scan_id']):
        scan = runs[0]

    return jsonify({
        'scan_in_progress': scanner.is_scanning,
        'timestamp': datetime.utcnow().isoformat() + 'Z',
        'scan': scan,
        **history,
    }), 200
