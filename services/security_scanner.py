import nmap
import threading
import logging
import time
import json
import socket
import ssl
import subprocess
import hashlib
import requests
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Any, Set
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict
from models import db, Device, Alert, Configuration
from sqlalchemy import and_
from config import Config
from core.health import record_heartbeat

logger = logging.getLogger(__name__)

class SecuritySeverity(Enum):
    """Enhanced security severity levels"""
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class SecurityAlert:
    """Represents a security-related alert"""
    device_id: int
    device_name: str
    alert_type: str  # 'new_service', 'suspicious_port', 'vulnerability', 'config_change'
    severity: str    # 'low', 'medium', 'high', 'critical'
    message: str
    detected_at: datetime
    port: Optional[int] = None
    service: Optional[str] = None
    version: Optional[str] = None
    risk_score: Optional[float] = None


@dataclass
class PortScanResult:
    """Represents the result of a port scan"""
    device_id: int
    ip_address: str
    port: int
    state: str       # 'open', 'closed', 'filtered'
    service: str
    version: str
    product: str
    extra_info: str
    confidence: int
    scanned_at: datetime

class NetworkSecurityScanner:
    """Enhanced enterprise-grade network security scanner for HomeNetMon with comprehensive vulnerability assessment"""

    # After nmap fails, how long to wait for a stop before calling it an error: systemd's SIGTERM kills nmap and
    # reaches the worker's handler (request_stop) at the same moment, and this thread can see nmap die first.
    STOP_GRACE = 1.0

    def __init__(self, app=None):
        self.app = app
        self.running = False
        self._stop_event = threading.Event()
        self._scan_guard = threading.Lock()
        self._scan_cancel = threading.Event()
        self.scan_interval = Config.SECURITY_SCAN_INTERVAL  # seconds between sweeps; daily by default, nmap sweeps can unsettle IoT devices
        self.nm = nmap.PortScanner()

        self.current_scan = {}
        self._reset_scan_progress()

        # Security scanning configuration
        self.scan_config = {
            'top_ports': 1000,  # Scan top 1000 most common ports
            'service_detection': True,
            'version_detection': True,
            # At nmap's default of 7, a port that accepts and then stays silent costs up to 156 s of probe waits, past
            # host_timeout. At 0 nmap sends the NULL probe and the probes registered for that port number: silent
            # copies of the Google speakers' ports took 46 s, where 1 and 2 (light mode) still hit 60 s.
            'version_intensity': 0,
            'aggressive_timing': True,  # T4 timing
            'skip_host_discovery': True,  # Assume hosts are up
            'max_concurrent_scans': 5,
            'host_timeout': '60s',  # Maximum time to scan one host
            'max_retries': 1,       # Reduce retries for problematic hosts
            'scan_delay': '10ms',   # Delay between probes
        }

        # Risk scoring weights
        self.risk_weights = {
            'ssh': 3,           # SSH access
            'telnet': 8,        # Unencrypted remote access
            'ftp': 5,           # File transfer
            'smtp': 4,          # Email server
            'http': 2,          # Web server
            'https': 1,         # Secure web server
            'rdp': 7,           # Remote desktop
            'vnc': 6,           # VNC remote access
            'snmp': 5,          # Network management
            'nfs': 4,           # Network file system
            'smb': 6,           # Windows file sharing
            'mysql': 5,         # Database
            'postgresql': 5,    # Database
            'mongodb': 5,       # Database
            'redis': 4,         # Cache/database
            'unknown': 2        # Unknown service
        }

        # Suspicious ports that should trigger alerts
        self.suspicious_ports = {
            23: 'telnet',       # Unencrypted remote access
            135: 'msrpc',       # Microsoft RPC
            139: 'netbios',     # NetBIOS
            445: 'smb',         # SMB/CIFS
            1433: 'mssql',      # Microsoft SQL Server
            3389: 'rdp',        # Remote Desktop
            5432: 'postgresql', # PostgreSQL
            5900: 'vnc',        # VNC
            6379: 'redis',      # Redis
            27017: 'mongodb'    # MongoDB
        }

        # Printer-specific ports that should NEVER be scanned
        # Scanning these causes printers to print garbage
        self.printer_ports_blacklist = {
            9100,   # JetDirect/RAW printing - CRITICAL: causes gibberish printing
            515,    # LPR/LPD printer protocol
            631,    # IPP (Internet Printing Protocol)
            9101,   # JetDirect alternative
            9102,   # JetDirect alternative
            9103,   # JetDirect alternative
            6310,   # HP JetDirect
        }

        # Never scan the host HomeNetMon runs on: nmap against its own addresses hangs
        # for hours and produced the "list indices" error every sweep.
        self._own_addresses = self._host_addresses()

    @staticmethod
    def _host_addresses():
        """IPv4 addresses of this host's interfaces (plus loopback)."""
        addresses = {'127.0.0.1'}
        try:
            import psutil
            for entries in psutil.net_if_addrs().values():
                for entry in entries:
                    if entry.family == socket.AF_INET and entry.address:
                        addresses.add(entry.address)
        except Exception as e:
            logger.debug(f"Could not list host addresses: {e}")
        return addresses

    def start_monitoring(self):
        """Start the security scanner monitoring loop"""
        if self.running:
            logger.warning("Security scanner already running")
            return

        self.running = True
        self._stop_event.clear()
        logger.info("Starting network security scanner")

        def scanner_loop():
            from core.health import record_heartbeat
            while not self._stop_event.is_set():
                try:
                    record_heartbeat('SecurityScanner')
                    self.run_security_scan()
                    # Idle in one-minute slices so the watchdog sees a heartbeat and a
                    # stop request is honoured promptly even with a daily interval.
                    deadline = time.time() + self.scan_interval
                    while not self._stop_event.is_set() and time.time() < deadline:
                        record_heartbeat('SecurityScanner')
                        self._stop_event.wait(min(60, max(1, deadline - time.time())))
                except Exception as e:
                    logger.error(f"Error in security scanner loop: {e}")
                    self._stop_event.wait(300)  # Wait 5 minutes on error
            self.running = False

        scanner_thread = threading.Thread(
            target=scanner_loop,
            daemon=True,
            name='SecurityScanner'
        )
        scanner_thread.start()

    def stop_monitoring(self):
        """Stop the security scanner monitoring"""
        self._stop_event.set()
        self.running = False
        logger.info("Security scanner stopped")

    def request_stop(self):
        """Begin a stop from a SIGTERM handler (core/shutdown.py): only sets the event, with no logging and no lock
        of its own. systemd's SIGTERM also kills a running port scan; scan_device_ports then knows why it failed,
        and run_security_scan scans no further device and records nothing, so no alert is closed on the strength
        of a scan that was cut short."""
        self._stop_event.set()

    def get_scan_progress(self):
        """Get current scan progress."""
        progress = dict(self.current_scan)
        if progress['status'] == 'running' and self._scan_cancel.is_set():
            progress['status'] = 'stopping'
        return progress

    def stop_current_scan(self):
        """Stop the sweep after the current device finishes."""
        if self.current_scan['status'] != 'running':
            return {'success': False, 'error': 'No scan is currently running'}
        self._scan_cancel.set()
        return {'success': True, 'message': 'Stopping after the current device finishes'}

    def _reset_scan_progress(self):
        """Reset scan progress tracking"""
        self.current_scan.update({
            'active': False,
            'start_time': None,
            'end_time': None,
            'status': 'idle',
            'progress': 0,
            'total_devices': 0,
            'devices_completed': 0,
            'devices_scanned': 0,
            'devices_failed': 0,
            'devices_skipped': 0,
            'devices_excluded': 0,
            'current_device': None,
            'current_device_progress': 0,
            'total_ports_scanned': 0,
            'open_ports_found': 0,
            'alerts_generated': 0,
            'error_message': None
        })

    def _update_scan_progress(self, **kwargs):
        """Update scan progress"""
        self.current_scan.update(kwargs)

        # Calculate overall progress
        if self.current_scan['total_devices'] > 0:
            device_progress = self.current_scan['devices_completed'] / self.current_scan['total_devices']
            current_device_progress = self.current_scan['current_device_progress'] / 100.0

            # Overall progress is completed devices + partial progress of current device
            overall_progress = device_progress + (current_device_progress / self.current_scan['total_devices'])
            self.current_scan['progress'] = min(100, int(overall_progress * 100))

    def reload_config(self):
        """Apply the Settings-page security keys (must run inside an app context)."""
        try:
            hours = int(Configuration.get_value('security_scan_interval_hours', '') or 0)
            if hours > 0:
                self.scan_interval = hours * 3600
            top_ports = int(Configuration.get_value('security_top_ports', '') or 0)
            if top_ports > 0:
                self.scan_config['top_ports'] = top_ports
            for key, setting in (('service_detection', 'security_service_detection'),
                                 ('version_detection', 'security_version_detection')):
                value = Configuration.get_value(setting, '')
                if value in ('true', 'false'):
                    self.scan_config[key] = value == 'true'
        except Exception as e:
            logger.warning(f"Could not apply security settings: {e}")

    def _reserve_scan(self):
        if not self._scan_guard.acquire(blocking=False):
            return False
        self._scan_cancel.clear()
        self._reset_scan_progress()
        self._update_scan_progress(active=True, status='running', start_time=datetime.utcnow())
        return True

    def run_security_scan(self):
        """Run a complete security scan of the network if the scanner is idle."""
        if self._reserve_scan():
            self._run_reserved_scan()

    def _run_reserved_scan(self):
        logger.info("Starting network security scan")
        try:
            if not self.app:
                raise RuntimeError('No Flask app context available')
            with self.app.app_context():
                self.reload_config()
                # Check if printer exclusion is enabled (default: true)
                exclude_printers = Configuration.get_value('exclude_printers_from_security_scan', 'true').lower() == 'true'

                # The devices DeviceMonitor pings (monitored, with an address in range), minus printers
                from services.device_counts import monitored_devices
                devices = monitored_devices()
                eligible_count = len(devices)

                if exclude_printers:
                    devices = [d for d in devices if d.device_type != 'printer']
                    logger.info("Excluding printers from security scan")
                total_devices = len(devices)

                self._update_scan_progress(total_devices=total_devices, devices_excluded=eligible_count - total_devices)
                logger.info(f"Found {total_devices} devices to scan")

                scan_results = []
                security_alerts = []
                completed_device_ids = []
                baseline_device_ids = []
                completed_results = []
                failed = skipped = 0

                for i, device in enumerate(devices):
                    if self._stop_event.is_set() or self._scan_cancel.is_set():
                        break

                    record_heartbeat('SecurityScanner')
                    try:
                        # Update progress for current device
                        self._update_scan_progress(
                            current_device=device.display_name,
                            current_device_progress=0
                        )

                        logger.info(f"Scanning device {i+1}/{total_devices}: {device.display_name} ({device.ip_address})")

                        # Update progress to show scanning started
                        self._update_scan_progress(current_device_progress=25)

                        outcome = {}
                        device_results = self.scan_device_ports(device, outcome)
                        if self._stop_event.is_set() or self._scan_cancel.is_set():
                            break
                        scan_results.extend(device_results)

                        # Update progress after port scan
                        self._update_scan_progress(
                            current_device_progress=75,
                            total_ports_scanned=self.current_scan['total_ports_scanned'] + len(device_results),
                            open_ports_found=self.current_scan['open_ports_found'] + len([r for r in device_results if r.state == 'open'])
                        )

                        # A completed scan with no completed scan before it in the comparison window is the
                        # device's baseline: every open port would otherwise be a new service
                        completed = not outcome.get('failed') and not outcome.get('skipped')
                        baseline = completed and not self._completed_scan_since(device.id, self._comparison_cutoff())
                        if completed and baseline:
                            baseline_device_ids.append(device.id)

                        # Analyze results for security issues
                        device_alerts = self.analyze_security_results(device, device_results, baseline=baseline)
                        security_alerts.extend(device_alerts)

                        # Close alerts for ports that are no longer open, but only after a scan that completed:
                        # a failed one's empty or partial list says nothing about which ports are closed
                        if completed:
                            completed_device_ids.append(device.id)
                            completed_results.append((device, device_results))
                        elif outcome.get('failed'):
                            failed += 1
                            self._log_kept_port_alerts(device)
                        else:
                            skipped += 1

                    except Exception as e:
                        failed += 1
                        logger.error(f"Error scanning device {device.id}: {e}")

                    self._update_scan_progress(
                        devices_completed=i + 1, devices_scanned=len(completed_device_ids),
                        devices_failed=failed, devices_skipped=skipped, current_device_progress=0,
                        alerts_generated=len(security_alerts)
                    )

                self._update_scan_progress(status='saving')
                if self._stop_event.is_set() or self._scan_cancel.is_set():
                    logger.info("Security scan interrupted by a stop: no scan results stored")
                    self._update_scan_progress(status='stopped', end_time=datetime.utcnow())
                    return

                if (scan_results or completed_device_ids) and self.store_scan_results(
                    scan_results, completed_device_ids, baseline_device_ids
                ) is False:
                    raise RuntimeError('Could not store security scan results')
                for device, results in completed_results:
                    self.resolve_closed_port_alerts(device, results)

                # Process security alerts
                if security_alerts:
                    logger.info(f"Found {len(security_alerts)} security issues")
                    self.process_security_alerts(security_alerts)
                else:
                    logger.info("No security issues detected")

                # Mark scan as completed
                self._update_scan_progress(
                    status='completed',
                    end_time=datetime.utcnow(),
                    progress=100,
                    current_device=None,
                    current_device_progress=0
                )

                logger.info(f"Network security scan completed - scanned {total_devices} devices, found {len([r for r in scan_results if r.state == 'open'])} open ports, generated {len(security_alerts)} alerts")

        except Exception as e:
            logger.error(f"Security scan failed: {e}")
            self._update_scan_progress(
                status='failed',
                end_time=datetime.utcnow(),
                error_message='Scan results could not be saved. Check the service log for details.'
            )
        finally:
            self._update_scan_progress(active=False, current_device=None, current_device_progress=0)
            self._scan_guard.release()

    def start_background_scan(self):
        """Start a background security scan"""
        if not self._reserve_scan():
            return {'success': False, 'error': 'Scan already in progress'}

        try:
            # Start scan in background thread
            scan_thread = threading.Thread(
                target=self._run_reserved_scan,
                daemon=True,
                name='BackgroundSecurityScan'
            )
            scan_thread.start()

            logger.info("Background security scan started")
            return {'success': True, 'message': 'Security scan started in background'}

        except Exception as e:
            logger.error(f"Failed to start background scan: {e}")
            self._update_scan_progress(active=False, status='failed', end_time=datetime.utcnow(),
                                       error_message='Could not start the security scan.')
            self._scan_guard.release()
            return {'success': False, 'error': 'Could not start the security scan.'}

    def scan_device_ports(self, device: Device, outcome=None) -> List[PortScanResult]:
        """Enhanced port scanning with comprehensive service detection. When the scan does not complete (nmap fails,
        the host hits --host-timeout, or the output cannot be read), ``outcome``, a dict the caller passes, gets
        ``failed = True``: the list returned is then empty or partial and says nothing about which ports are closed.
        A device not scanned (a printer, this host) gets ``skipped = True``."""
        if outcome is None:
            outcome = {}
        results = []

        # Skip scanning printers entirely to prevent them from printing junk
        if device.device_type == 'printer':
            logger.info(f"Skipping security scan for printer: {device.display_name} ({device.ip_address})")
            outcome['skipped'] = True
            return results

        # Double-check: Skip if hostname suggests it's a printer
        hostname_lower = (device.hostname or '').lower()
        printer_indicators = ['printer', 'print', 'epson', 'canon', 'brother',
                             'laserjet', 'deskjet', 'officejet', 'pixma']
        # 'hp' only as a prefix (hpidd3428): inside a word it matched "LaunchPad"
        if hostname_lower.startswith('hp') or any(indicator in hostname_lower for indicator in printer_indicators):
            logger.info(f"Skipping security scan for likely printer: {device.display_name} ({device.ip_address})")
            # Auto-update device type if not already set
            if device.device_type != 'printer':
                device.device_type = 'printer'
                db.session.commit()
                logger.info(f"Auto-classified {device.display_name} as printer based on hostname")
            outcome['skipped'] = True
            return results

        # Skip problematic devices that cause hangs
        if device.ip_address in self._own_addresses:
            logger.warning(f"Skipping security scan for problematic device: {device.display_name} ({device.ip_address}) - known to cause hangs")
            outcome['skipped'] = True
            return results

        try:
            # Build enhanced nmap command arguments with timeouts
            nmap_args = f"-T4 --top-ports {self.scan_config['top_ports']}"
            nmap_args += f" --host-timeout {self.scan_config['host_timeout']}"
            nmap_args += f" --max-retries {self.scan_config['max_retries']}"
            nmap_args += f" --scan-delay {self.scan_config['scan_delay']}"

            # CRITICAL: Exclude printer ports to prevent gibberish printing
            # Build port exclusion list
            excluded_ports = list(self.printer_ports_blacklist)
            if excluded_ports:
                # Convert ports to ranges for nmap exclusion
                exclude_str = ','.join(str(p) for p in excluded_ports)
                nmap_args += f" --exclude-ports {exclude_str}"
                logger.debug(f"Excluding printer ports from scan: {exclude_str}")

            if self.scan_config['service_detection']:
                nmap_args += f" -sV --version-intensity {self.scan_config['version_intensity']}"

            if self.scan_config['skip_host_discovery']:
                nmap_args += " -Pn"

            # OS detection requires root privileges - disabled for CAP_NET_RAW mode
            # nmap_args += " -O --osscan-limit"

            logger.debug(f"Running enhanced nmap scan with timeouts: nmap {nmap_args} {device.ip_address}")

            # Set overall scan timeout to prevent infinite hangs
            scan_start_time = time.time()
            max_scan_time = 300  # 5 minutes maximum per device

            try:
                record_heartbeat('SecurityScanner')
                scan_result = self.nm.scan(device.ip_address, arguments=nmap_args)
                scan_duration = time.time() - scan_start_time

                if scan_duration > max_scan_time:
                    logger.warning(f"Security scan for {device.display_name} took {scan_duration:.1f}s (exceeded {max_scan_time}s limit)")

            except Exception as e:
                scan_duration = time.time() - scan_start_time
                outcome['failed'] = True
                if self._stop_event.wait(self.STOP_GRACE):
                    # SIGTERM killed nmap; python-nmap's message is the half-written XML
                    logger.info(f"Security scan of {device.display_name} cut short by a stop after {scan_duration:.1f}s")
                    return results
                logger.error(f"Security scan failed for {device.display_name} after {scan_duration:.1f}s: {e}")
                # results is the (empty) port list: continue with the other devices
                return results

            if self._host_timed_out():
                # nmap gave up on the host and reports it "up" with no ports, which reads as every port closed
                outcome['failed'] = True
                logger.info(f"Security scan of {device.display_name} hit its {self.scan_config['host_timeout']} "
                            f"host timeout after {scan_duration:.1f}s: its open ports are unknown")
                return results

            # Parse results
            if device.ip_address in scan_result['scan']:
                host_info = scan_result['scan'][device.ip_address]

                # Parse TCP ports
                if 'tcp' in host_info:
                    for port, port_info in host_info['tcp'].items():
                        # Skip printer ports even if they somehow got scanned
                        if port in self.printer_ports_blacklist:
                            logger.warning(f"Skipping printer port {port} in results for {device.ip_address}")
                            continue

                        # Auto-detect printer if port 9100 is found (shouldn't happen with blacklist)
                        if port == 9100 and device.device_type != 'printer':
                            logger.warning(f"Port 9100 detected on {device.display_name} - auto-classifying as printer")
                            device.device_type = 'printer'
                            db.session.commit()
                            # Stop scanning this device
                            outcome['skipped'] = True
                            return results

                        result = PortScanResult(
                            device_id=device.id,
                            ip_address=device.ip_address,
                            port=port,
                            state=port_info.get('state', 'unknown'),
                            # python-nmap always sets 'name', to "" when nmap could not name the port
                            service=port_info.get('name') or 'unknown',
                            version=port_info.get('version', ''),
                            product=port_info.get('product', ''),
                            extra_info=port_info.get('extrainfo', ''),
                            confidence=port_info.get('conf', 0),
                            scanned_at=datetime.utcnow()
                        )
                        results.append(result)

                        logger.debug(f"Found service: {device.ip_address}:{port} - {result.service} {result.version}")

                # Parse UDP ports if enabled
                if 'udp' in host_info:
                    for port, port_info in host_info['udp'].items():
                        result = PortScanResult(
                            device_id=device.id,
                            ip_address=device.ip_address,
                            port=port,
                            state=port_info.get('state', 'unknown'),
                            service=f"udp/{port_info.get('name') or 'unknown'}",
                            version=port_info.get('version', ''),
                            product=port_info.get('product', ''),
                            extra_info=port_info.get('extrainfo', ''),
                            confidence=port_info.get('conf', 0),
                            scanned_at=datetime.utcnow()
                        )
                        results.append(result)

        except Exception as e:
            outcome['failed'] = True
            logger.error(f"Error scanning {device.ip_address}: {e}")

        return results

    def _host_timed_out(self) -> bool:
        """Whether nmap's --host-timeout ended the last scan (one host per scan). python-nmap drops the host's
        timedout="true", so look in nmap's raw XML: bytes after a scan, str after analyse_nmap_xml_scan(). Quotes
        inside attribute values are escaped, so only nmap's own markup can match."""
        output = self.nm.get_nmap_last_output()
        if isinstance(output, bytes):
            return b'timedout="true"' in output
        return isinstance(output, str) and 'timedout="true"' in output

    def analyze_security_results(self, device: Device, scan_results: List[PortScanResult],
                                 baseline: bool = False) -> List[SecurityAlert]:
        """Analyze scan results for security issues. A ``baseline`` scan has nothing to compare with, so it raises
        no new-service alerts; the suspicious-port and high-risk checks still apply."""
        alerts = []
        current_services = {(r.port, r.service) for r in scan_results if r.state == 'open'}

        # Check for new services
        if baseline:
            logger.info(f"First completed scan of {device.display_name}: {len(current_services)} open port(s) "
                        f"recorded as its baseline, no new-service alerts")
            new_services = set()
        else:
            # Compared by port, as the alert is keyed: nmap can name an open port differently from one scan to the
            # next (Sonos 1443 was upnp, then ies-lm at --version-intensity 0), and that is not a new service.
            previous_ports = {r['port'] for r in self.get_previous_scan_results(device.id)}
            new_services = {(port, service) for port, service in current_services if port not in previous_ports}
        for port, service in new_services:
            alert = SecurityAlert(
                device_id=device.id,
                device_name=device.display_name,
                alert_type='new_service',
                severity=self.calculate_service_severity(port, service),
                # python-nmap gives an empty name when nmap could not name the port
                message=(f"New service detected: {service} on port {port}" if service
                         else f"New service detected on port {port}"),
                detected_at=datetime.utcnow(),
                port=port,
                service=service,
                risk_score=self.calculate_risk_score(port, service)
            )
            alerts.append(alert)

        # Check for suspicious ports
        for result in scan_results:
            if result.state == 'open' and result.port in self.suspicious_ports:
                alert = SecurityAlert(
                    device_id=device.id,
                    device_name=device.display_name,
                    alert_type='suspicious_port',
                    severity='high',
                    message=(f"Suspicious service detected: {result.service} on port {result.port}" if result.service
                             else f"Suspicious service detected on port {result.port}"),
                    detected_at=datetime.utcnow(),
                    port=result.port,
                    service=result.service,
                    version=result.version,
                    risk_score=self.calculate_risk_score(result.port, result.service)
                )
                alerts.append(alert)

        # Check for high-risk services
        for result in scan_results:
            if result.state == 'open':
                risk_score = self.calculate_risk_score(result.port, result.service)
                if risk_score >= 9:  # Much higher risk threshold to reduce false alarms
                    # python-nmap gives an empty version (and name) when nmap could not detect it
                    label = f"{result.service} v{result.version}" if result.version else result.service
                    alert = SecurityAlert(
                        device_id=device.id,
                        device_name=device.display_name,
                        alert_type='vulnerability',
                        severity='critical' if risk_score >= 8 else 'high',
                        message=(f"High-risk service: {label} on port {result.port}" if label
                                 else f"High-risk service on port {result.port}"),
                        detected_at=datetime.utcnow(),
                        port=result.port,
                        service=result.service,
                        version=result.version,
                        risk_score=risk_score
                    )
                    alerts.append(alert)

        return alerts

    def calculate_risk_score(self, port: int, service: str) -> float:
        """Calculate risk score for a service"""
        base_score = self.risk_weights.get(service.lower(), self.risk_weights['unknown'])

        # Adjust score based on port
        if port in self.suspicious_ports:
            base_score += 2

        # Well-known insecure services
        if service.lower() in ['telnet', 'ftp', 'http']:
            base_score += 1

        # Secure services get lower scores
        if service.lower() in ['https', 'ssh']:
            base_score = max(1, base_score - 1)

        return min(10.0, base_score)

    def calculate_service_severity(self, port: int, service: str) -> str:
        """Calculate severity level for a service"""
        risk_score = self.calculate_risk_score(port, service)

        # Much higher thresholds to reduce alert sensitivity
        if risk_score >= 9.5:
            return 'critical'
        elif risk_score >= 8:
            return 'high'
        elif risk_score >= 6:
            return 'medium'
        else:
            return 'low'

    def resolve_closed_port_alerts(self, device: Device, scan_results: List['PortScanResult']) -> int:
        """Resolve this device's open port-keyed security alerts whose port is no longer open.

        Alerts are keyed by alert_subtype='port_<n>' (see create_security_alert).
        Returns the number resolved. Runs inside the caller's app context.
        """
        try:
            open_ports = {r.port for r in scan_results if r.state == 'open'}
            resolved = 0
            for alert, port in self._open_port_alerts(device):
                if port not in open_ports:
                    alert.resolved = True
                    alert.resolved_at = datetime.utcnow()
                    resolved += 1
            if resolved:
                db.session.commit()
                logger.info(f"Resolved {resolved} security alert(s) for {device.display_name}: port(s) no longer open")
            return resolved
        except Exception as e:
            logger.error(f"Error resolving closed-port alerts for device {device.id}: {e}")
            db.session.rollback()
            return 0

    def _open_port_alerts(self, device: Device) -> List[Tuple[Alert, int]]:
        """This device's open port-keyed security alerts, each with its port: the ones resolve_closed_port_alerts
        closes. Runs inside the caller's app context."""
        keyed = []
        for alert in Alert.query.filter(
            Alert.device_id == device.id,
            Alert.alert_type.like('security_%'),
            Alert.alert_subtype.like('port_%'),
            Alert.resolved == False,  # SQLAlchemy expression
        ).all():
            try:
                keyed.append((alert, int(alert.alert_subtype.split('_', 1)[1])))
            except (ValueError, IndexError):
                continue
        return keyed

    def _log_kept_port_alerts(self, device: Device):
        """After a port scan that did not complete: say that the device's open-port alerts stay open, if it has any."""
        try:
            if self._open_port_alerts(device):
                logger.info(f"Kept the open-port alerts of {device.display_name}: its port scan failed")
        except Exception as e:
            logger.error(f"Error reading the open-port alerts of device {device.id}: {e}")
            db.session.rollback()

    def _comparison_cutoff(self) -> datetime:
        """Start of the window a scan is compared with. It reaches back far enough to include the previous scan at
        the configured cadence; the old fixed 24 h window was shorter than the daily interval, so every open port was
        "new" on every scan."""
        lookback_seconds = max(24 * 3600, 2 * int(self.scan_interval) + 3600)
        return datetime.utcnow() - timedelta(seconds=lookback_seconds)

    def _completed_scan_since(self, device_id: int, cutoff: datetime) -> bool:
        """Whether a completed port scan of this device was recorded since ``cutoff`` (store_scan_results writes a
        scan_completed event for each one, ports found or not). If the lookup fails, answer True: the scan is then
        compared as before rather than taken as a baseline."""
        try:
            from models import SecurityEvent
            return db.session.query(SecurityEvent.id).filter(
                SecurityEvent.device_id == device_id,
                SecurityEvent.event_type == 'scan_completed',
                SecurityEvent.created_at >= cutoff,
            ).first() is not None
        except Exception as e:
            logger.error(f"Error looking up the previous scans of device {device_id}: {e}")
            db.session.rollback()
            return True

    def get_previous_scan_results(self, device_id: int) -> List[Dict]:
        """Open services seen in the previous scan(s) of this device, for change detection."""
        try:
            from models import SecurityScan

            cutoff_time = self._comparison_cutoff()

            previous_scans = db.session.query(SecurityScan).filter(
                and_(
                    SecurityScan.device_id == device_id,
                    SecurityScan.scanned_at >= cutoff_time,
                    SecurityScan.state == 'open'
                )
            ).all()

            return [
                {
                    'port': scan.port,
                    'service': scan.service,
                    'version': scan.version,
                    'risk_score': scan.risk_score
                }
                for scan in previous_scans
            ]

        except Exception as e:
            logger.error(f"Error getting previous scan results: {e}")
            return []

    def store_scan_results(self, scan_results: List[PortScanResult], completed_device_ids, baseline_device_ids=()):
        """Store observations and completion evidence for devices whose scans finished."""
        try:
            from models import SecurityScan, SecurityEvent

            logger.info(f"Storing {len(scan_results)} scan results")

            # Store individual scan results
            for result in scan_results:
                # Calculate risk score
                risk_score = self.calculate_risk_score(result.port, result.service)

                security_scan = SecurityScan(
                    device_id=result.device_id,
                    ip_address=result.ip_address,
                    port=result.port,
                    state=result.state,
                    service=result.service,
                    version=result.version,
                    product=result.product,
                    extra_info=result.extra_info,
                    confidence=result.confidence,
                    risk_score=risk_score,
                    scanned_at=result.scanned_at
                )

                db.session.add(security_scan)

            # Create a security event for the completed scan
            for device_id in completed_device_ids:
                device_results = [r for r in scan_results if r.device_id == device_id]
                open_ports = {r.port: r.service for r in device_results if r.state == 'open'}
                risk_sum = sum(self.calculate_risk_score(port, service) for port, service in open_ports.items())
                event_metadata = {
                    'ports_scanned': len(device_results),
                    'open_ports': len(open_ports),
                    'services_found': sorted({s for s in open_ports.values() if s}),
                    'scan_duration': 'unknown',
                    'baseline': device_id in baseline_device_ids,
                    'avg_risk_score': risk_sum / len(open_ports) if open_ports else 0,
                }

                security_event = SecurityEvent(
                    device_id=device_id,
                    event_type='scan_completed',
                    severity='info',
                    message=f"Security scan completed: {len(open_ports)} open ports found",
                    event_metadata=json.dumps(event_metadata),
                    created_at=datetime.utcnow()
                )

                db.session.add(security_event)

            db.session.commit()
            logger.info("Security scan results stored successfully")
            return True

        except Exception as e:
            logger.error(f"Error storing scan results: {e}")
            db.session.rollback()
            return False

    def process_security_alerts(self, security_alerts: List[SecurityAlert]):
        """Process detected security alerts"""
        for alert in security_alerts:
            try:
                logger.warning(
                    f"SECURITY ALERT - Device: {alert.device_name}, "
                    f"Type: {alert.alert_type}, Severity: {alert.severity}, "
                    f"Message: {alert.message}"
                )

                # Create alert record (None when deduplicated or suppressed); create_alert notifies
                self.create_security_alert(alert)

            except Exception as e:
                logger.error(f"Error processing security alert: {e}")

    def create_security_alert(self, alert: SecurityAlert):
        """Create a security alert record"""
        try:
            from models import Alert

            # Create alert with security-specific data
            alert_data = {
                'alert_type': alert.alert_type,
                'port': alert.port,
                'service': alert.service,
                'version': alert.version,
                'risk_score': alert.risk_score
            }

            alert_type = f'security_{alert.alert_type}'
            # Alert has no metadata column (the old `metadata=` kwarg was silently
            # dropped); the port lives in alert_subtype so the lifecycle can key on it.
            subtype = f'port_{alert.port}' if alert.port is not None else None
            message = f"[SECURITY] {alert.message}"
            logger.debug(f"Security alert data: {json.dumps(alert_data)}")

            manager = getattr(self.app, 'alert_manager', None) if self.app else None
            if manager is not None:
                db_alert = manager.create_alert(alert.device_id, alert_type, alert.severity, message,
                                                subtype=subtype, notify=True)
                if db_alert is None:
                    return None
            else:
                db_alert = Alert(device_id=alert.device_id, alert_type=alert_type, alert_subtype=subtype,
                                 severity=alert.severity, message=message, created_at=alert.detected_at)
                db.session.add(db_alert)
                db.session.commit()

            logger.info(f"Created security alert for device {alert.device_name}")
            return db_alert

        except Exception as e:
            logger.error(f"Error creating security alert: {e}")
            db.session.rollback()

    def get_security_summary(self, hours: int = 24) -> Dict:
        """Security alert statistics for the security page."""
        try:
            from models import SecurityEvent

            start_time = datetime.utcnow() - timedelta(hours=hours)
            security_alerts = Alert.query.filter(
                Alert.alert_type.startswith('security_', autoescape=True), Alert.created_at >= start_time
            ).all()
            completions = db.session.query(
                db.func.count(db.distinct(db.func.date(SecurityEvent.created_at))),
                db.func.count(db.distinct(SecurityEvent.device_id)),
            ).filter(SecurityEvent.event_type == 'scan_completed', SecurityEvent.created_at >= start_time).one()
            recent_scans, scanned_devices = completions

            summary = {
                'total_alerts': len(security_alerts),
                'by_severity': {'low': 0, 'medium': 0, 'high': 0, 'critical': 0},
                'by_type': {},
                'recent_scans': recent_scans,
                'devices_scanned': scanned_devices,
            }
            for alert in security_alerts:
                summary['by_severity'][alert.severity] = summary['by_severity'].get(alert.severity, 0) + 1
                alert_type = alert.alert_type.replace('security_', '')
                summary['by_type'][alert_type] = summary['by_type'].get(alert_type, 0) + 1
            return summary

        except Exception as e:
            logger.error(f"Error getting security summary: {e}")
            return {'error': str(e)}


    def manual_scan_device(self, device_id: int) -> Dict:
        """Port-scan one device now and raise alerts for anything new or suspicious."""
        if not self._scan_guard.acquire(blocking=False):
            return {'success': False, 'error': 'Another security scan is already in progress.'}
        try:
            with self.app.app_context():
                device = Device.query.get(device_id)
                if not device:
                    return {'error': 'Device not found'}

                logger.info(f"Manual security scan requested for {device.display_name}")
                outcome = {}
                scan_results = self.scan_device_ports(device, outcome)
                if outcome.get('skipped'):
                    return {'success': False, 'error': 'This device is excluded from security scans.'}
                if outcome.get('failed'):
                    return {'success': False, 'error': 'The device scan could not finish.'}
                baseline = not self._completed_scan_since(device.id, self._comparison_cutoff())
                security_alerts = self.analyze_security_results(device, scan_results, baseline=baseline)

                if not self.store_scan_results(scan_results, (device.id,), (device.id,) if baseline else ()):
                    return {'success': False, 'error': 'Could not save the device scan.'}
                if security_alerts:
                    self.process_security_alerts(security_alerts)

                return {
                    'success': True,
                    'device_name': device.display_name,
                    'ports_scanned': len(scan_results),
                    'open_ports': len([r for r in scan_results if r.state == 'open']),
                    'security_alerts': len(security_alerts),
                    'alerts': [
                        {
                            'type': a.alert_type,
                            'severity': a.severity,
                            'message': a.message,
                            'risk_score': a.risk_score
                        } for a in security_alerts
                    ],
                }

        except Exception as e:
            logger.error(f"Error in manual device scan: {e}")
            return {'success': False, 'error': 'Could not run the device scan.'}
        finally:
            self._scan_guard.release()


# Global security scanner service instance
security_scanner = NetworkSecurityScanner()
