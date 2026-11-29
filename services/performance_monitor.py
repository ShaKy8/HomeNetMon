import time
import threading
import logging
import statistics
from datetime import datetime, timedelta
from collections import defaultdict
from models import db, Device, MonitoringData, PerformanceMetrics, Configuration, Alert
from config import Config

logger = logging.getLogger(__name__)

class PerformanceMonitor:
    """Service for aggregating and analyzing device performance metrics"""

    def __init__(self, app=None, socketio=None):
        self.app = app
        self.socketio = socketio
        self.is_running = False
        self.monitor_thread = None
        self._stop_event = threading.Event()
        self.collection_interval = 300  # Default 5 minutes

        # Performance alert thresholds
        self.alert_thresholds = {
            'health_score_critical': 50,     # Critical alert when health < 50
            'health_score_warning': 70,      # Warning alert when health < 70
            'health_score_recovery': 80,     # Recovery threshold
            'responsiveness_critical': 40,   # Critical responsiveness threshold
            'reliability_critical': 60,      # Critical reliability threshold
            'consecutive_periods': 2         # Require 2 consecutive periods below threshold
        }

    def get_config_value(self, key, default):
        """Get configuration value from database or use default"""
        try:
            if self.app:
                with self.app.app_context():
                    return Configuration.get_value(key, str(default))
            else:
                return Configuration.get_value(key, str(default))
        except:
            return str(default)

    def collect_device_performance_metrics(self, device_id, collection_period_minutes=60):
        """Collect and aggregate performance metrics for a specific device"""
        try:
            if not self.app:
                logger.error("No Flask app context available for performance collection")
                return None

            with self.app.app_context():
                device = Device.query.get(device_id)
                if not device or not device.is_monitored:
                    return None

                logger.debug(f"Collecting performance metrics for device {device.display_name}")

                # Define time window for collection
                end_time = datetime.utcnow()
                start_time = end_time - timedelta(minutes=collection_period_minutes)

                # Collect response time data
                response_data = MonitoringData.query.filter(
                    MonitoringData.device_id == device_id,
                    MonitoringData.timestamp >= start_time,
                    MonitoringData.timestamp <= end_time
                ).order_by(MonitoringData.timestamp).all()

                if not response_data:
                    # No probes in the window: nothing to score. (Scoring anyway
                    # produced a constant 63.0 for every offline device.)
                    logger.debug(f"No monitoring data for device {device.display_name} in window")
                    return None

                # Calculate response time metrics
                response_metrics = self._calculate_response_metrics(response_data)

                # Calculate availability metrics
                availability_metrics = self._calculate_availability_metrics(response_data)

                # Calculate quality metrics (jitter, packet loss)
                quality_metrics = self._calculate_quality_metrics(response_data)

                # Calculate health scores
                health_scores = PerformanceMetrics.calculate_health_score(
                    response_metrics, availability_metrics, None, quality_metrics
                )
                if health_scores is None:
                    return None

                # Create performance metrics record
                performance_record = PerformanceMetrics(
                    device_id=device_id,
                    timestamp=end_time,

                    # Response time metrics
                    avg_response_time=response_metrics.get('avg_ms'),
                    min_response_time=response_metrics.get('min_ms'),
                    max_response_time=response_metrics.get('max_ms'),
                    response_time_std_dev=response_metrics.get('std_dev_ms'),

                    # Availability metrics
                    uptime_percentage=availability_metrics.get('uptime_percentage'),
                    total_checks=availability_metrics.get('total_checks'),
                    successful_checks=availability_metrics.get('successful_checks'),
                    failed_checks=availability_metrics.get('failed_checks'),

                    # Per-device bandwidth is not measurable from the host; columns stay NULL.

                    # Quality metrics
                    jitter_ms=quality_metrics.get('jitter_ms'),
                    packet_loss_percentage=quality_metrics.get('packet_loss_percentage'),
                    connection_stability_score=quality_metrics.get('stability_score'),

                    # Health scores
                    health_score=health_scores.get('overall_health'),
                    responsiveness_score=health_scores.get('responsiveness'),
                    reliability_score=health_scores.get('reliability'),
                    efficiency_score=health_scores.get('efficiency'),

                    # Collection metadata
                    collection_period_minutes=collection_period_minutes,
                    sample_count=len(response_data),
                    anomaly_count=self._count_anomalies(response_data, [])
                )

                db.session.add(performance_record)
                db.session.commit()

                logger.debug(f"Collected performance metrics for {device.display_name}: "
                           f"Health={health_scores.get('overall_health', 0):.1f}")

                # Check for performance alerts
                self._check_performance_alerts(device, performance_record)

                return performance_record

        except Exception as e:
            logger.error(f"Error collecting performance metrics for device {device_id}: {e}")
            if self.app:
                with self.app.app_context():
                    db.session.rollback()
            return None

    def _calculate_response_metrics(self, response_data):
        """Calculate response time statistics"""
        if not response_data:
            return {'avg_ms': None, 'min_ms': None, 'max_ms': None, 'std_dev_ms': None}

        # Filter out None values (failed pings)
        response_times = [r.response_time for r in response_data if r.response_time is not None]

        if not response_times:
            return {'avg_ms': None, 'min_ms': None, 'max_ms': None, 'std_dev_ms': None}

        return {
            'avg_ms': statistics.mean(response_times),
            'min_ms': min(response_times),
            'max_ms': max(response_times),
            'std_dev_ms': statistics.stdev(response_times) if len(response_times) > 1 else 0
        }

    def _calculate_availability_metrics(self, response_data):
        """Calculate availability and uptime statistics"""
        if not response_data:
            return {
                'uptime_percentage': None,  # unknown, not zero
                'total_checks': 0,
                'successful_checks': 0,
                'failed_checks': 0
            }

        total_checks = len(response_data)
        successful_checks = sum(1 for r in response_data if r.response_time is not None)
        failed_checks = total_checks - successful_checks
        uptime_percentage = (successful_checks / total_checks * 100) if total_checks > 0 else 0

        return {
            'uptime_percentage': uptime_percentage,
            'total_checks': total_checks,
            'successful_checks': successful_checks,
            'failed_checks': failed_checks
        }

    def _calculate_quality_metrics(self, response_data):
        """Calculate network quality metrics (jitter, packet loss)"""
        if not response_data:
            return {
                'jitter_ms': None,
                'packet_loss_percentage': 0,
                'stability_score': 0
            }

        # Calculate jitter (variation in response times)
        response_times = [r.response_time for r in response_data if r.response_time is not None]
        jitter = 0

        if len(response_times) > 1:
            # Calculate jitter as standard deviation of response times
            jitter = statistics.stdev(response_times)

        # Calculate packet loss percentage
        total_packets = len(response_data)
        lost_packets = sum(1 for r in response_data if r.response_time is None)
        packet_loss_pct = (lost_packets / total_packets * 100) if total_packets > 0 else 0

        # Calculate stability score (higher is better)
        stability_score = 100
        if jitter > 0:
            stability_score = max(0, 100 - (jitter * 2))  # Reduce score based on jitter
        stability_score = max(0, stability_score - (packet_loss_pct * 10))  # Reduce score based on packet loss

        return {
            'jitter_ms': jitter,
            'packet_loss_percentage': packet_loss_pct,
            'stability_score': stability_score
        }

    def _count_anomalies(self, response_data, bandwidth_data):
        """Count anomalies in the data (spikes, drops, etc.)"""
        anomaly_count = 0

        try:
            # Check for response time anomalies
            response_times = [r.response_time for r in response_data if r.response_time is not None]
            if len(response_times) > 3:
                mean_response = statistics.mean(response_times)
                std_response = statistics.stdev(response_times)
                threshold = mean_response + (2 * std_response)  # 2 standard deviations

                anomaly_count += sum(1 for rt in response_times if rt > threshold)

            # Check for bandwidth anomalies
            if bandwidth_data:
                total_rates = [(b.bandwidth_in_mbps or 0) + (b.bandwidth_out_mbps or 0)
                              for b in bandwidth_data]
                if len(total_rates) > 3:
                    mean_bandwidth = statistics.mean(total_rates)
                    std_bandwidth = statistics.stdev(total_rates)
                    upper_threshold = mean_bandwidth + (2 * std_bandwidth)

                    anomaly_count += sum(1 for rate in total_rates if rate > upper_threshold)

        except Exception as e:
            logger.debug(f"Error counting anomalies: {e}")

        return anomaly_count

    def collect_all_devices_performance(self):
        """Collect performance metrics for all monitored devices"""
        try:
            if not self.app:
                logger.error("No Flask app context available for performance collection")
                return

            with self.app.app_context():
                # The devices DeviceMonitor pings: monitored, with an address in range
                from services.device_counts import monitored_devices
                devices = monitored_devices()

                if not devices:
                    logger.debug("No monitored devices found")
                    return

                logger.info(f"Collecting performance metrics for {len(devices)} devices")

                # Get collection period from configuration
                collection_period = int(self.get_config_value('performance_collection_period', '60'))

                successful_collections = 0

                for device in devices:
                    try:
                        result = self.collect_device_performance_metrics(
                            device.id, collection_period
                        )
                        if result:
                            successful_collections += 1
                    except Exception as e:
                        logger.error(f"Error collecting metrics for device {device.display_name}: {e}")

                logger.info(f"Successfully collected performance metrics for "
                          f"{successful_collections}/{len(devices)} devices")

        except Exception as e:
            logger.error(f"Error during performance collection cycle: {e}")

    def cleanup_old_performance_data(self):
        """Clean up old performance metrics based on retention policy"""
        if not self.app:
            return

        try:
            with self.app.app_context():
                retention_days = int(self.get_config_value('performance_retention_days', '30'))
                cutoff_date = datetime.utcnow() - timedelta(days=retention_days)

                deleted_count = db.session.query(PerformanceMetrics)\
                    .filter(PerformanceMetrics.timestamp < cutoff_date)\
                    .delete()

                db.session.commit()

                if deleted_count > 0:
                    logger.info(f"Cleaned up {deleted_count} old performance records")

        except Exception as e:
            logger.error(f"Error during performance data cleanup: {e}")
            if self.app:
                with self.app.app_context():
                    db.session.rollback()

    def start_monitoring(self):
        """Start the continuous performance monitoring process"""
        self.is_running = True
        logger.info("Starting performance monitoring")

        # Cleanup old data on startup
        self.cleanup_old_performance_data()

        from core.health import record_heartbeat
        while not self._stop_event.is_set():
            record_heartbeat('PerformanceMonitor')
            try:
                # Collect performance metrics for all devices
                self.collect_all_devices_performance()

                # Clean up old data periodically (every 10 cycles)
                if hasattr(self, '_cleanup_counter'):
                    self._cleanup_counter += 1
                else:
                    self._cleanup_counter = 1

                if self._cleanup_counter >= 10:
                    self.cleanup_old_performance_data()
                    self._cleanup_counter = 0

                # Wait for next collection cycle
                collection_interval = int(self.get_config_value('performance_collection_interval', '300'))
                self._stop_event.wait(collection_interval)

            except Exception as e:
                logger.error(f"Error in performance monitoring loop: {e}")
                time.sleep(60)  # Wait before retrying

        self.is_running = False
        logger.info("Performance monitoring stopped")

    def stop_monitoring(self):
        """Stop the performance monitoring process"""
        logger.info("Stopping performance monitor")
        self._stop_event.set()
        self.is_running = False

    def reload_config(self):
        """Reload configuration for hot-reload support"""
        try:
            logger.info("Reloading PerformanceMonitor configuration")
            if self.app:
                with self.app.app_context():
                    collection_interval = self.get_config_value('performance_collection_interval', '300')
                    collection_period = self.get_config_value('performance_collection_period', '60')
                    retention_days = self.get_config_value('performance_retention_days', '30')

                    logger.info(f"PerformanceMonitor config reloaded - "
                              f"collection_interval: {collection_interval}s, "
                              f"collection_period: {collection_period}min, "
                              f"retention: {retention_days} days")
        except Exception as e:
            logger.error(f"Error reloading PerformanceMonitor configuration: {e}")

    def set_socketio(self, socketio):
        """Set the SocketIO instance for real-time updates"""
        self.socketio = socketio

    def _check_performance_alerts(self, device, performance_record):
        """Check performance metrics and generate alerts if thresholds are exceeded"""
        try:
            if not self.app:
                return

            with self.app.app_context():
                if not device.alerts_on_down or device.availability_expectation() != 'expected_online':
                    # Health scores come from ICMP only; a phone that ignores pings while asleep
                    # looks unhealthy. Devices that do not alert when down do not alert on health.
                    return
                health_score = performance_record.health_score or 0
                responsiveness_score = performance_record.responsiveness_score or 0
                reliability_score = performance_record.reliability_score or 0

                # Get thresholds from configuration - dramatically less sensitive to reduce alert noise
                critical_threshold = float(self.get_config_value('performance_alert_critical_threshold', '15'))  # Only extremely poor performance
                warning_threshold = float(self.get_config_value('performance_alert_warning_threshold', '25'))   # Only significant issues
                recovery_threshold = float(self.get_config_value('performance_alert_recovery_threshold', '40'))  # Faster recovery

                # Check for critical health score alerts
                if health_score < critical_threshold:
                    if self._should_create_alert(device, 'performance_critical', health_score):
                        self._create_performance_alert(
                            device, 'performance_critical',
                            f"Device performance is critically low: {health_score:.1f}% health score",
                            {
                                'health_score': health_score,
                                'responsiveness_score': responsiveness_score,
                                'reliability_score': reliability_score,
                                'threshold': critical_threshold
                            }
                        )

                # Check for warning health score alerts
                elif health_score < warning_threshold:
                    if self._should_create_alert(device, 'performance_warning', health_score):
                        self._create_performance_alert(
                            device, 'performance_warning',
                            f"Device performance is below normal: {health_score:.1f}% health score",
                            {
                                'health_score': health_score,
                                'responsiveness_score': responsiveness_score,
                                'reliability_score': reliability_score,
                                'threshold': warning_threshold
                            }
                        )

                # Check for recovery (resolve existing alerts if performance improved)
                elif health_score >= recovery_threshold:
                    self._resolve_performance_alerts(device, health_score)

                # Check component-specific alerts - dramatically less sensitive to reduce noise
                if responsiveness_score < 10:  # Only catastrophically poor responsiveness
                    if self._should_create_alert(device, 'performance_responsiveness', responsiveness_score):
                        self._create_performance_alert(
                            device, 'performance_responsiveness',
                            f"Device responsiveness is catastrophically poor: {responsiveness_score:.1f}% score",
                            {'responsiveness_score': responsiveness_score, 'threshold': 10}
                        )

                if reliability_score < 15:  # Only catastrophically poor reliability
                    if self._should_create_alert(device, 'performance_reliability', reliability_score):
                        self._create_performance_alert(
                            device, 'performance_reliability',
                            f"Device reliability is catastrophically poor: {reliability_score:.1f}% score",
                            {'reliability_score': reliability_score, 'threshold': 15}
                        )

        except Exception as e:
            logger.error(f"Error checking performance alerts for device {device.display_name}: {e}")

    def _should_create_alert(self, device, alert_subtype, current_value):
        """Check if we should create a new alert based on consecutive failures"""
        try:
            # Check if there's already an active alert of this type
            existing_alert = Alert.query.filter_by(
                device_id=device.id,
                alert_type='performance',
                alert_subtype=alert_subtype,
                resolved=False
            ).first()

            if existing_alert:
                logger.debug(f"Performance alert already active for {device.display_name}: {alert_subtype}")
                return False

            # Check consecutive periods below threshold
            consecutive_periods = int(self.get_config_value('performance_alert_consecutive_periods', '2'))

            # Get recent performance records
            recent_cutoff = datetime.utcnow() - timedelta(hours=2)
            recent_records = PerformanceMetrics.query.filter(
                PerformanceMetrics.device_id == device.id,
                PerformanceMetrics.timestamp >= recent_cutoff
            ).order_by(PerformanceMetrics.timestamp.desc()).limit(consecutive_periods).all()

            if len(recent_records) < consecutive_periods:
                logger.debug(f"Not enough recent data for {device.display_name}: {len(recent_records)} < {consecutive_periods}")
                return False

            # Check if all recent records are below threshold - updated to match new thresholds
            threshold_map = {
                'performance_critical': float(self.get_config_value('performance_alert_critical_threshold', '15')),
                'performance_warning': float(self.get_config_value('performance_alert_warning_threshold', '25')),
                'performance_responsiveness': 10,
                'performance_reliability': 15
            }

            threshold = threshold_map.get(alert_subtype, 70)

            consecutive_below = 0
            for record in recent_records:
                if alert_subtype.endswith('_responsiveness'):
                    value = record.responsiveness_score or 0
                elif alert_subtype.endswith('_reliability'):
                    value = record.reliability_score or 0
                else:
                    value = record.health_score or 0

                if value < threshold:
                    consecutive_below += 1
                else:
                    break

            should_alert = consecutive_below >= consecutive_periods
            logger.debug(f"Alert check for {device.display_name} ({alert_subtype}): {consecutive_below}/{consecutive_periods} consecutive periods below {threshold}")

            return should_alert

        except Exception as e:
            logger.error(f"Error checking if should create alert: {e}")
            return False

    def _create_performance_alert(self, device, alert_subtype, message, details):
        """Create a new performance alert"""
        try:
            # Determine severity based on alert type
            severity_map = {
                'performance_critical': 'critical',
                'performance_warning': 'warning',
                'performance_responsiveness': 'warning',
                'performance_reliability': 'warning'
            }

            severity = severity_map.get(alert_subtype, 'warning')

            # Create through AlertManager so suppression rules, correlation and dedup
            # apply (this path used to write Alert rows directly and bypass them all).
            manager = getattr(self.app, 'alert_manager', None) if self.app else None
            if manager is not None:
                alert = manager.create_alert(device.id, 'performance', severity, message,
                                             subtype=alert_subtype, notify=True)
                if alert is None:
                    return
            else:  # no manager attached (tests / standalone use)
                if device.availability_expectation() != 'expected_online':
                    return
                alert = Alert(device_id=device.id, alert_type='performance', alert_subtype=alert_subtype,
                              severity=severity, message=message, created_at=datetime.utcnow(),
                              resolved=False, acknowledged=False)
                db.session.add(alert)
                db.session.commit()

            logger.warning(f"Performance alert created for {device.display_name}: {message}")

            # Emit real-time alert update if we have socketio
            if self.socketio:
                try:
                    alert_data = {
                        'id': alert.id,
                        'device_id': device.id,
                        'device_name': device.display_name,
                        'device_ip': device.ip_address,
                        'alert_type': 'performance',
                        'alert_subtype': alert_subtype,
                        'severity': severity,
                        'message': message,
                        'details': details,
                        'created_at': alert.created_at.isoformat() + 'Z',
                        'acknowledged': False,
                        'resolved': False
                    }

                    self.socketio.emit('alert_update', {
                        'type': 'alert_created',
                        'alert': alert_data,
                        'action': 'created',
                        'timestamp': datetime.utcnow().isoformat() + 'Z'
                    })

                    # Also emit performance-specific alert
                    self.socketio.emit('performance_alert', {
                        'type': 'performance_alert_created',
                        'device': {
                            'id': device.id,
                            'name': device.display_name,
                            'ip': device.ip_address
                        },
                        'alert': alert_data,
                        'timestamp': datetime.utcnow().isoformat() + 'Z'
                    })

                except Exception as e:
                    logger.error(f"Error emitting performance alert: {e}")

            return alert

        except Exception as e:
            logger.error(f"Error creating performance alert: {e}")
            if self.app:
                with self.app.app_context():
                    db.session.rollback()
            return None

    def _resolve_performance_alerts(self, device, current_health_score):
        """Resolve existing performance alerts when performance improves"""
        try:
            if not self.app:
                return

            with self.app.app_context():
                # Find active performance alerts for this device
                active_alerts = Alert.query.filter_by(
                    device_id=device.id,
                    alert_type='performance',
                    resolved=False
                ).all()

                recovery_threshold = float(self.get_config_value('performance_alert_recovery_threshold', '40'))

                for alert in active_alerts:
                    should_resolve = False

                    if alert.alert_subtype in ['performance_critical', 'performance_warning']:
                        # Resolve if health score is above recovery threshold
                        should_resolve = current_health_score >= recovery_threshold
                    elif alert.alert_subtype == 'performance_responsiveness':
                        # Get latest responsiveness score - faster recovery with new threshold
                        latest_record = PerformanceMetrics.query.filter_by(device_id=device.id)\
                            .order_by(PerformanceMetrics.timestamp.desc()).first()
                        should_resolve = latest_record and (latest_record.responsiveness_score or 0) >= 25
                    elif alert.alert_subtype == 'performance_reliability':
                        # Get latest reliability score - faster recovery with new threshold
                        latest_record = PerformanceMetrics.query.filter_by(device_id=device.id)\
                            .order_by(PerformanceMetrics.timestamp.desc()).first()
                        should_resolve = latest_record and (latest_record.reliability_score or 0) >= 30

                    if should_resolve:
                        alert.resolved = True
                        alert.resolved_at = datetime.utcnow()
                        resolution_message = f"Performance improved: Health score now {current_health_score:.1f}%"

                        logger.info(f"Resolved performance alert for {device.display_name}: {alert.message}")

                        # Emit resolution update
                        if self.socketio:
                            try:
                                self.socketio.emit('alert_update', {
                                    'type': 'alert_resolved',
                                    'alert': {
                                        'id': alert.id,
                                        'device_id': device.id,
                                        'device_name': device.display_name,
                                        'resolved': True,
                                        'resolution_message': resolution_message
                                    },
                                    'action': 'resolved',
                                    'timestamp': datetime.utcnow().isoformat() + 'Z'
                                })

                                self.socketio.emit('performance_alert', {
                                    'type': 'performance_alert_resolved',
                                    'device': {
                                        'id': device.id,
                                        'name': device.display_name,
                                        'ip': device.ip_address
                                    },
                                    'alert_id': alert.id,
                                    'resolution_message': resolution_message,
                                    'timestamp': datetime.utcnow().isoformat() + 'Z'
                                })
                            except Exception as e:
                                logger.error(f"Error emitting alert resolution: {e}")

                db.session.commit()

        except Exception as e:
            logger.error(f"Error resolving performance alerts for device {device.display_name}: {e}")
            if self.app:
                with self.app.app_context():
                    db.session.rollback()

    def get_performance_alert_summary(self):
        """Get summary of current performance alerts"""
        try:
            if not self.app:
                return None

            with self.app.app_context():
                # Get active performance alerts
                active_alerts = Alert.query.filter_by(
                    alert_type='performance',
                    resolved=False
                ).all()

                alert_summary = {
                    'total_active': len(active_alerts),
                    'by_severity': {'critical': 0, 'warning': 0, 'info': 0},
                    'by_subtype': {},
                    'recent_alerts': []
                }

                for alert in active_alerts:
                    # Count by severity
                    alert_summary['by_severity'][alert.severity] += 1

                    # Count by subtype
                    subtype = alert.alert_subtype or 'unknown'
                    alert_summary['by_subtype'][subtype] = alert_summary['by_subtype'].get(subtype, 0) + 1

                    # Add to recent alerts (last 10)
                    if len(alert_summary['recent_alerts']) < 10:
                        alert_summary['recent_alerts'].append({
                            'id': alert.id,
                            'device_name': alert.device.display_name,
                            'device_ip': alert.device.ip_address,
                            'severity': alert.severity,
                            'message': alert.message,
                            'created_at': alert.created_at.isoformat() + 'Z',
                            'subtype': alert.alert_subtype
                        })

                return alert_summary

        except Exception as e:
            logger.error(f"Error getting performance alert summary: {e}")
            return None

# Create global instance
performance_monitor = PerformanceMonitor()
