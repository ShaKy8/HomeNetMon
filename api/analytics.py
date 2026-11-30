import logging
from flask import Blueprint, current_app, request, jsonify
from datetime import datetime, timedelta, timezone
from sqlalchemy import func, and_, or_
from models import db, Device, MonitoringData, Alert, WanCheck
from collections import defaultdict
from math import ceil, isfinite
import statistics
from api.rate_limited_endpoints import create_endpoint_limiter
from core.error_handler import ValidationError, handle_errors

logger = logging.getLogger(__name__)

from services.health_score import calculate_health_score, generate_health_recommendations
from services.network_topology import NetworkTopologyEngine

analytics_bp = Blueprint('analytics', __name__)


def _window_hours(default: int, max_days: int = 90) -> int:
    """Time window from ``?hours=`` or ``?days=`` (the analytics page sends either)."""
    days = request.args.get('days', type=int)
    if days is not None and days > 0:
        return min(days, max_days) * 24
    hours = request.args.get('hours', default=default, type=int)
    return max(1, min(hours, max_days * 24))


@analytics_bp.route('/gateway-telemetry', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_gateway_telemetry():
    """Saved gateway reachability and the latest optional read-only UPnP IGD sample."""
    hours = _window_hours(default=24, max_days=7)
    now = datetime.utcnow()
    latest = WanCheck.query.order_by(WanCheck.timestamp.desc(), WanCheck.id.desc()).first()
    gateway = latest.gateway_ip if latest else None
    observed = {
        'state': 'unknown', 'checked_at': None, 'rtt_ms': None, 'avg_rtt_ms': None,
        'successful_checks': 0, 'checks': 0, 'hours': hours,
    }
    if gateway:
        checks, successful, average = db.session.query(
            func.count(WanCheck.id), func.count().filter(WanCheck.gateway_up.is_(True)),
            func.avg(WanCheck.gateway_rtt_ms).filter(WanCheck.gateway_up.is_(True)),
        ).filter(WanCheck.gateway_ip == gateway, WanCheck.timestamp >= now - timedelta(hours=hours)).one()
        interval = current_app.wan_monitor.interval()
        stale = now - latest.timestamp > timedelta(seconds=3 * interval)
        observed.update(state='stale' if stale else 'reachable' if latest.gateway_up else 'unreachable',
                        checked_at=latest.timestamp.isoformat() + 'Z', rtt_ms=latest.gateway_rtt_ms,
                        avg_rtt_ms=round(average, 1) if average is not None else None,
                        successful_checks=successful, checks=checks)
    bandwidth = current_app.bandwidth_monitor
    telemetry = bandwidth.gateway_telemetry.snapshot(gateway, interval=bandwidth.gateway_telemetry_interval)
    return jsonify({'gateway': gateway, 'observed': observed, 'telemetry': telemetry})



def _latency_bucket_start(timestamp, minutes):
    return timestamp.replace(minute=timestamp.minute // minutes * minutes, second=0, microsecond=0)


def _latency_lane(observations, bucket_starts, minutes):
    # A target change would make one line compare different network paths.
    target = next((name for _, name, _, _ in reversed(observations) if name), None)
    excluded_samples = 0
    buckets = {at: [] for at in bucket_starts}
    for at, name, replied, rtt in observations:
        if not name:
            continue
        if name != target:
            excluded_samples += 1
            continue
        buckets[_latency_bucket_start(at, minutes)].append((replied, rtt))

    result = []
    for at, samples in buckets.items():
        replies = sorted(rtt for replied, rtt in samples if replied and rtt is not None and rtt >= 0 and isfinite(rtt))
        result.append({
            'at': at.isoformat() + 'Z',
            'samples': len(samples),
            'misses': sum(replied is False for replied, _ in samples),
            'median_ms': round(statistics.median(replies), 2) if replies else None,
            'p95_ms': round(replies[ceil(len(replies) * 0.95) - 1], 2) if replies else None,
            'peak_ms': round(replies[-1], 2) if replies else None,
        })
    return {'target': target, 'excluded_samples': excluded_samples, 'buckets': result}


@analytics_bp.route('/wan-latency', methods=['GET'])
@create_endpoint_limiter('relaxed')
@handle_errors()
def get_wan_latency():
    """Bucket saved gateway and primary external ping latency for ?hours=24 or 168."""
    raw_hours = request.args.get('hours', '24')
    if raw_hours not in ('24', '168'):
        raise ValidationError('hours must be 24 or 168.', field='hours')
    hours = int(raw_hours)
    minutes = 15 if hours == 24 else 60
    through = datetime.now(timezone.utc).replace(tzinfo=None)
    since = through - timedelta(hours=hours)
    first_bucket = _latency_bucket_start(since, minutes)
    last_bucket = _latency_bucket_start(through, minutes)
    step = timedelta(minutes=minutes)
    bucket_starts = [first_bucket + i * step for i in range((last_bucket - first_bucket) // step + 1)]

    rows = db.session.query(
        WanCheck.timestamp, WanCheck.gateway_ip, WanCheck.gateway_up, WanCheck.gateway_rtt_ms,
        WanCheck.target, WanCheck.internet_up, WanCheck.target_rtt_ms,
    ).filter(WanCheck.timestamp.between(since, through)).order_by(WanCheck.timestamp, WanCheck.id).all()
    return jsonify({
        'hours': hours, 'bucket_minutes': minutes,
        'since': since.isoformat() + 'Z', 'through': through.isoformat() + 'Z',
        'gateway': _latency_lane([(r.timestamp, r.gateway_ip, r.gateway_up, r.gateway_rtt_ms) for r in rows],
                                 bucket_starts, minutes),
        'external': _latency_lane([(r.timestamp, r.target, r.internet_up, r.target_rtt_ms) for r in rows],
                                  bucket_starts, minutes),
    })


@analytics_bp.route('/network-health-score', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_network_health_score():
    """Calculate overall network health score"""
    try:
        hours = _window_hours(default=24)
        cutoff = datetime.utcnow() - timedelta(hours=hours)

        # Device counts share one definition with /api/monitoring/summary and the dashboard
        from services.device_counts import summarize
        counts = summarize()
        total_devices = counts['monitored_devices']
        if total_devices == 0:
            return jsonify({'error': 'No monitored devices found'}), 404

        devices_up = counts['devices_up']

        # Consolidated query for monitoring metrics (avg, total, successful in one query)
        monitoring_stats = db.session.query(
            func.avg(MonitoringData.response_time).label('avg_response'),
            func.count(MonitoringData.id).label('total_pings'),
            func.count(MonitoringData.response_time).label('successful_pings')
        ).filter(MonitoringData.timestamp >= cutoff).first()

        avg_response = monitoring_stats.avg_response or 0
        total_pings = monitoring_stats.total_pings or 0
        successful_pings = monitoring_stats.successful_pings or 0

        success_rate = (successful_pings / total_pings * 100) if total_pings > 0 else 0
        uptime_percentage = (devices_up / total_devices * 100)

        active_alerts = counts['active_alerts']

        # Use standardized health score calculation (consistent with Health Overview)
        health_score = calculate_health_score(
            devices_up, total_devices, avg_response, active_alerts, success_rate
        )

        # Determine health status
        if health_score >= 90:
            status = 'excellent'
            status_color = '#28a745'
        elif health_score >= 75:
            status = 'good'
            status_color = '#17a2b8'
        elif health_score >= 60:
            status = 'fair'
            status_color = '#ffc107'
        elif health_score >= 40:
            status = 'poor'
            status_color = '#fd7e14'
        else:
            status = 'critical'
            status_color = '#dc3545'

        return jsonify({
            'health_score': round(health_score, 1),
            'status': status,
            'status_color': status_color,
            'metrics': {
                'total_devices': total_devices,
                'devices_up': devices_up,
                'devices_online': devices_up,  # Alias for consistency with Health Overview
                'uptime_percentage': round(uptime_percentage, 1),
                'avg_response_time': round(avg_response, 2),
                'success_rate': round(success_rate, 1),
                'total_pings': total_pings,
                'successful_pings': successful_pings,
                'active_alerts': active_alerts
            },
            'recommendations': generate_health_recommendations(health_score, avg_response, success_rate, active_alerts)
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@analytics_bp.route('/device-insights', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_general_device_insights():
    """Get insights about device patterns and behavior"""
    try:
        hours = _window_hours(default=168)  # Default 7 days
        uptime_days = hours // 24 if hours >= 24 else 1

        # Fetch all monitored devices once
        devices = Device.query.filter_by(is_monitored=True).all()
        device_ids = [d.id for d in devices]

        # Batch fetch uptime and monitoring data to avoid N+1 queries
        batch_data = Device.batch_get_device_data(device_ids, include_uptime=True, uptime_days=uptime_days)

        # Build device list with uptime from batch data
        devices_with_uptime = []
        fastest_devices = []
        for device in devices:
            uptime = batch_data['uptime_percentages'].get(device.id)
            devices_with_uptime.append({
                'id': device.id,
                'name': device.display_name,
                'ip': device.ip_address,
                'uptime': uptime,
                'type': device.device_type
            })

            # Get response time from batch monitoring data
            monitoring_data = batch_data['monitoring_data'].get(device.id)
            if monitoring_data and monitoring_data.response_time is not None:
                fastest_devices.append({
                    'id': device.id,
                    'name': device.display_name,
                    'ip': device.ip_address,
                    'response_time': monitoring_data.response_time
                })

        # Sort by uptime
        sampled = [device for device in devices_with_uptime if device['uptime'] is not None]
        most_reliable = sorted(sampled, key=lambda x: x['uptime'], reverse=True)[:5]
        least_reliable = sorted(sampled, key=lambda x: x['uptime'])[:5]

        # Device type analysis
        type_stats = defaultdict(lambda: {'count': 0, 'uptimes': []})
        for device_data in devices_with_uptime:
            device_type = device_data['type'] or 'Unknown'
            type_stats[device_type]['count'] += 1
            if device_data['uptime'] is not None:
                type_stats[device_type]['uptimes'].append(device_data['uptime'])

        # Convert to list for JSON
        device_types = [
            {
                'type': type_name,
                'count': stats['count'],
                'avg_uptime': round(statistics.mean(stats['uptimes']), 1) if stats['uptimes'] else None
            }
            for type_name, stats in type_stats.items()
        ]
        device_types.sort(key=lambda x: x['type'])

        # Sort response times
        fastest_devices.sort(key=lambda x: x['response_time'])
        fastest_top5 = fastest_devices[:5]
        slowest_top5 = fastest_devices[-5:][::-1]

        return jsonify({
            'hours': hours,
            'most_reliable': most_reliable,
            'least_reliable': least_reliable,
            'device_types': device_types,
            'fastest_devices': fastest_top5,
            'slowest_devices': slowest_top5,
            'summary': {
                'total_monitored': len(devices_with_uptime),
                'sampled_devices': len(sampled),
                'avg_network_uptime': round(statistics.mean([d['uptime'] for d in sampled]), 1) if sampled else None,
                'device_type_count': len(device_types)
            }
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@analytics_bp.route('/usage-patterns', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_usage_patterns():
    """Analyze device usage patterns over time"""
    try:
        hours = _window_hours(default=168)
        cutoff = datetime.utcnow() - timedelta(hours=hours)
        hourly = [[0, 0] for _ in range(24)]
        daily = defaultdict(lambda: {'samples': 0, 'successes': 0, 'latency_sum': 0})
        rows = db.session.query(MonitoringData.timestamp, MonitoringData.response_time).filter(
            MonitoringData.timestamp >= cutoff
        ).yield_per(1000)

        for timestamp, response_time in rows:
            activity = hourly[timestamp.hour]
            activity[0] += 1
            day = daily[timestamp.strftime('%Y-%m-%d')]
            day['samples'] += 1
            if response_time is not None:
                activity[1] += 1
                day['successes'] += 1
                day['latency_sum'] += response_time

        hourly_chart = [{
            'hour': f'{hour:02d}:00',
            'total_pings': samples,
            'success_rate': round(successes / samples * 100, 1) if samples else None,
        } for hour, (samples, successes) in enumerate(hourly)]
        daily_chart = [{
            'date': date,
            'total_responses': data['samples'],
            'avg_response_time': round(data['latency_sum'] / data['successes'], 2) if data['successes'] else None,
        } for date, data in sorted(daily.items())]

        weekdays = [[0, 0] for _ in range(7)]
        for date, data in daily.items():
            day = weekdays[datetime.fromisoformat(date).weekday()]
            day[0] += data['samples']
            day[1] += data['successes']
        weekly_chart = [{
            'day': day,
            'total_pings': samples,
            'success_rate': round(successes / samples * 100, 1) if samples else None,
        } for day, (samples, successes) in zip(
            ('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'),
            weekdays,
            strict=True,
        )]

        total = sum(samples for samples, _ in hourly)
        peak = max(range(24), key=lambda hour: hourly[hour][0]) if total else None
        quiet = min(range(24), key=lambda hour: hourly[hour][0]) if total else None
        return jsonify({
            'hours': hours,
            'hourly_patterns': hourly_chart,
            'daily_trends': daily_chart,
            'weekly_patterns': weekly_chart,
            'insights': {
                'peak_hour': f'{peak:02d}:00' if peak is not None else None,
                'peak_activity': hourly[peak][0] if peak is not None else 0,
                'quiet_hour': f'{quiet:02d}:00' if quiet is not None else None,
                'quiet_activity': hourly[quiet][0] if quiet is not None else 0,
                'total_data_points': total,
            },
        })
    except Exception:
        logger.exception('Could not load probe coverage')
        return jsonify({'error': 'Could not load probe coverage'}), 500


def _compare_periods(recent, previous, *, higher_is_better):
    if len(recent) < 7 or len(previous) < 7:
        return 'insufficient_data'
    change = statistics.mean(recent) - statistics.mean(previous)
    if change == 0:
        return 'stable'
    return 'improving' if (change > 0) == higher_is_better else 'degrading'


@analytics_bp.route('/network-trends', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_network_trends():
    """Get network performance trends over time"""
    try:
        hours = _window_hours(default=30 * 24)
        now = datetime.utcnow()
        cutoff = now - timedelta(hours=hours)
        hourly = hours <= 24

        def empty_bucket():
            return {'latency_sum': 0, 'successful': 0, 'samples': 0, 'devices': set()}

        buckets = defaultdict(empty_bucket)
        rows = db.session.query(MonitoringData.timestamp, MonitoringData.response_time, MonitoringData.device_id).filter(
            MonitoringData.timestamp >= cutoff
        ).yield_per(1000)

        for timestamp, response_time, device_id in rows:
            key = timestamp.replace(minute=0, second=0, microsecond=0)
            if not hourly:
                key = key.replace(hour=0)
            stats = buckets[key]
            stats['samples'] += 1
            stats['devices'].add(device_id)
            if response_time is not None:
                stats['successful'] += 1
                stats['latency_sum'] += response_time

        trend_data = []
        step = timedelta(hours=1) if hourly else timedelta(days=1)
        first = cutoff.replace(minute=0, second=0, microsecond=0)
        if not hourly:
            first = first.replace(hour=0)
        point = first
        while buckets and point <= now:
            stats = buckets.get(point, {})
            samples = stats.get('samples', 0)
            successful = stats.get('successful', 0)
            trend_data.append({
                'date': point.strftime('%Y-%m-%d'),
                'timestamp': point.isoformat() + 'Z',
                'avg_response_time': round(stats['latency_sum'] / successful, 2) if successful else None,
                'success_rate': round(successful / samples * 100, 1) if samples else None,
                'total_pings': samples,
                'active_devices': len(stats.get('devices', ())),
            })
            point += step

        response_trend = reliability_trend = 'insufficient_data'
        if not hourly:
            # Compare complete UTC days so an in-progress day's incomplete sample cannot skew a comparison.
            today = now.date()
            recent_start = (today - timedelta(days=7)).isoformat()
            previous_start = (today - timedelta(days=14)).isoformat()
            today = today.isoformat()
            if cutoff <= datetime.fromisoformat(previous_start):
                def values(start, end, metric):
                    return [row[metric] for row in trend_data
                            if start <= row['date'] < end and row[metric] is not None]

                response_trend = _compare_periods(
                    values(recent_start, today, 'avg_response_time'),
                    values(previous_start, recent_start, 'avg_response_time'),
                    higher_is_better=False,
                )
                reliability_trend = _compare_periods(
                    values(recent_start, today, 'success_rate'),
                    values(previous_start, recent_start, 'success_rate'),
                    higher_is_better=True,
                )

        return jsonify({
            'hours': hours,
            'granularity': 'hour' if hourly else 'day',
            'trend_data': trend_data,
            'analysis': {
                'response_trend': response_trend,
                'reliability_trend': reliability_trend,
                'data_points': sum(row['total_pings'] for row in trend_data),
                'date_range': {
                    'start': cutoff.strftime('%Y-%m-%d'),
                    'end': now.strftime('%Y-%m-%d'),
                },
            },
        })
    except Exception:
        logger.exception('Could not load network trends')
        return jsonify({'error': 'Could not load network trends'}), 500


# The network map (templates/topology.html) reads this; the engine keeps its own cache.
network_topology = NetworkTopologyEngine()


@analytics_bp.route('/topology/visualization', methods=['GET'])
@create_endpoint_limiter('relaxed')
def get_topology_visualization():
    """Get network topology data optimized for visualization"""
    try:
        force_refresh = str(request.args.get('force_refresh', '')).lower() in ('1', 'true', 'yes')

        # Get full topology
        topology = network_topology.discover_network_topology(force_refresh=force_refresh)

        if 'error' in topology:
            return jsonify(topology), 500

        # Extract visualization-specific data
        visualization_data = topology.get('visualization_data', {})

        # Enhance with additional metadata for visualization
        enhanced_visualization = {
            'nodes': visualization_data.get('nodes', []),
            'edges': visualization_data.get('edges', []),
            'clusters': visualization_data.get('clusters', []),
            'layout_hints': visualization_data.get('layout_hints', {}),
            'metadata': {
                'total_nodes': len(visualization_data.get('nodes', [])),
                'total_edges': len(visualization_data.get('edges', [])),
                'total_clusters': len(visualization_data.get('clusters', [])),
                'discovery_timestamp': topology['discovery_metadata']['discovered_at'],
                'network_segments': len(topology.get('network_segments', {})),
                'infrastructure_devices': len(topology.get('infrastructure_devices', {}).get('critical_services', []))
            },
            'legend': {
                'node_types': {
                    'infrastructure': 'Network infrastructure devices (routers, switches)',
                    'endpoint': 'End devices (computers, phones, IoT)'
                },
                'node_sizes': {
                    'xlarge': 'Gateway used for reachability checks',
                    'large': 'Infrastructure devices',
                    'medium': 'Regular network devices'
                },
                'edge_types': {
                    'parent_child': 'Inferred gateway dependency',
                    'latency_peer': 'Inferred from similar probe response times',
                    'subnet_gateway': 'Subnet gateway relationship'
                }
            }
        }

        return jsonify({
            'visualization': enhanced_visualization,
            'timestamp': datetime.utcnow().isoformat()
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500
