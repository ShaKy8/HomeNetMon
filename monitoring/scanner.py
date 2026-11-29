import nmap
import time
import threading
import ipaddress
import subprocess
import re
import logging
from datetime import datetime, timedelta
from manuf import manuf
from models import db, Device, DeviceIpHistory, Configuration
from config import Config
from services.push_notifications import push_service
from monitoring.notification_policy import NotificationPolicy

logger = logging.getLogger(__name__)

class NetworkScanner:
    # After nmap fails, how long to wait for a stop before calling it an error: systemd's SIGTERM kills nmap and
    # reaches the worker's handler (request_stop) at the same moment, and this thread can see nmap die first.
    STOP_GRACE = 1.0

    def __init__(self, app=None):
        self.nm = nmap.PortScanner()
        self.mac_parser = manuf.MacParser()
        self._mdns_budget = 0          # unicast mDNS probes allowed in the current scan
        self._dhcp_leases = None       # cached DHCP_LEASES_FILE contents for the current scan
        self.is_running = False
        self._scan_lock = threading.Lock()
        self._scan_status = None
        self._sweep_failed = False
        self.scan_thread = None
        self._stop_event = threading.Event()
        self.app = app

        # Configuration caching for hot-reload
        self._config_cache = {}
        self._config_versions = {}
        self._last_config_check = datetime.utcnow()

        # Track new devices for notifications
        self._devices_before_scan = set()
        self._new_devices_found = []

    @property
    def is_scanning(self):
        return self._scan_lock.locked()

    def scan_status(self):
        """Return the active or most recent discovery scan in this worker."""
        snapshot = self._scan_status
        return snapshot.copy() if snapshot is not None else None

    def _update_scan_status(self, **changes):
        # Publish complete snapshots so readers never see a half-written phase change.
        timestamp = datetime.utcnow().isoformat() + 'Z'
        self._scan_status = {**self._scan_status, **changes, 'updated_at': timestamp}
        return self._scan_status

    def _finish_scan(self, status, label, message=None, **counts):
        self._update_scan_status(status=status, phase='done', phase_label=label, message=message,
                                 finished_at=datetime.utcnow().isoformat() + 'Z', **counts)

    def _emit_scan_event(self, event, **data):
        try:
            if hasattr(self.app, 'socketio'):
                self.app.socketio.emit(event, {**data, 'timestamp': datetime.utcnow().isoformat() + 'Z',
                                              'scan': self.scan_status()}, namespace='/')
        except Exception as e:
            logger.error(f"Error emitting {event}: {e}")

    def _emit_scan_progress(self, phase, progress, stage, devices_found=0, new_devices=0, *, devices_processed=None):
        self._update_scan_status(phase=phase, phase_label=stage, devices_found=devices_found, new_devices=new_devices,
                                 devices_processed=devices_processed)
        self._emit_scan_event('scan_progress', progress=progress, stage=stage,
                              devices_found=devices_found, new_devices=new_devices)

    def get_config_value(self, key, default):
        """Get configuration value from database with hot-reload support"""
        try:
            with self.app.app_context():
                # Check if we need to reload configuration (every 10 seconds)
                now = datetime.utcnow()
                if (now - self._last_config_check).total_seconds() > 10:
                    self._check_config_changes()
                    self._last_config_check = now

                # Return cached value if available and valid
                if key in self._config_cache:
                    return self._config_cache[key]

                # Load from database and cache
                value = Configuration.get_value(key, str(default))
                self._config_cache[key] = value
                self._config_versions[key] = Configuration.get_config_version(key)
                return value
        except Exception as e:
            logger.error(f"Error getting config value {key}: {e}")
            return str(default)

    def _check_config_changes(self):
        """Check for configuration changes and reload if needed"""
        try:
            with self.app.app_context():
                # Check each cached config for version changes
                for key in list(self._config_cache.keys()):
                    current_version = Configuration.get_config_version(key)
                    cached_version = self._config_versions.get(key, 0)

                    if current_version != cached_version:
                        # Configuration changed, reload it
                        new_value = Configuration.get_value(key, self._config_cache[key])
                        old_value = self._config_cache[key]
                        self._config_cache[key] = new_value
                        self._config_versions[key] = current_version

                        logger.info(f"Configuration reloaded: {key} changed from '{old_value}' to '{new_value}'")

                        # Trigger specific actions for certain config changes
                        if key == 'network_range' and old_value != new_value:
                            self._handle_network_range_change(old_value, new_value)

        except Exception as e:
            logger.error(f"Error checking config changes: {e}")

    def _handle_network_range_change(self, old_range, new_range):
        """Handle network range configuration change"""
        logger.info(f"Network range changed from {old_range} to {new_range}")
        self.apply_network_range(new_range)
        # Trigger a network scan with the new range if not currently scanning
        if not self.is_scanning:
            logger.info("Triggering network scan with new range")
            threading.Thread(target=self.scan_network, daemon=True, name='NetworkRangeScan').start()

    def apply_network_range(self, network_range):
        """Archive devices outside ``network_range`` and resume ones that fall back inside it.

        Devices keep their rows and history; only ``is_monitored`` changes. Returns
        (archived, resumed) counts. Runs its own app context.
        """
        from services.device_counts import ip_in_range, parse_network
        network = parse_network(network_range)
        if network is None or not self.app:
            return 0, 0
        archived = resumed = 0
        with self.app.app_context():
            try:
                for device in Device.query.filter(Device.ip_address.isnot(None)).all():
                    inside = ip_in_range(device.ip_address, network)
                    if device.is_monitored and not inside:
                        device.is_monitored = False
                        device.updated_at = datetime.utcnow()
                        archived += 1
                    elif inside and not device.is_monitored and device.last_seen and \
                            device.last_seen >= datetime.utcnow() - timedelta(days=1):
                        device.is_monitored = True
                        device.updated_at = datetime.utcnow()
                        resumed += 1
                db.session.commit()
            except Exception as e:
                logger.error(f"Error applying network range {network_range}: {e}")
                db.session.rollback()
        if archived or resumed:
            logger.info(f"Network range {network_range}: archived {archived}, resumed {resumed} device(s)")
        return archived, resumed

    def get_adaptive_scan_interval(self):
        """Get adaptive scan interval based on network activity and time of day"""
        base_interval = int(self.get_config_value('scan_interval', Config.SCAN_INTERVAL))

        try:
            current_hour = datetime.now().hour

            # Reduce scanning during typical sleep hours (11 PM - 7 AM)
            if current_hour >= 23 or current_hour <= 7:
                return base_interval * 2  # Double interval during night hours

            # Reduce scanning during typical work hours (9 AM - 5 PM) when network is more active
            elif 9 <= current_hour <= 17:
                return int(base_interval * 1.5)  # 1.5x interval during day

            # Normal interval during evening hours
            else:
                return base_interval

        except Exception as e:
            logger.warning(f"Error calculating adaptive scan interval: {e}")
            return base_interval

    def reload_config(self):
        """Force reload all cached configuration"""
        logger.info("Force reloading all configuration")
        self._config_cache.clear()
        self._config_versions.clear()
        self._last_config_check = datetime.utcnow()
        self._check_config_changes()

    def get_arp_table(self):
        """Hosts the kernel has confirmed on the link: neighbour entries in REACHABLE
        state, read from ``ip -4 neigh`` (monitoring/neighbors.py).

        A STALE entry is not evidence of anything -- the cache keeps it for hours after
        the host left -- and treating it as "seen just now" is what made every scan
        "recover" sleeping phones and re-alert on them 45 minutes later. Where iproute2
        is missing, ``arp -a`` is parsed instead; it carries no state, so every entry
        counts."""
        from monitoring import neighbors
        try:
            return [{'ip': ip, 'mac': mac, 'source': 'arp'} for ip, mac in neighbors.present_hosts().items()]
        except (OSError, subprocess.TimeoutExpired) as e:
            logger.debug(f"ip neigh unavailable ({e}); falling back to arp -a")
        except Exception as e:
            logger.error(f"Error reading neighbour table: {e}")
            return []

        devices = []
        try:
            result = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=10, shell=False)
        except (subprocess.SubprocessError, OSError) as e:
            logger.warning(f"Could not execute ip neigh or arp: {e}")
            return devices
        for line in result.stdout.strip().split('\n'):
            # Match patterns like: 192.168.86.1 at aa:bb:cc:dd:ee:ff on en0
            ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
            mac_match = re.search(r'([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}', line)
            if ip_match and mac_match:
                devices.append({'ip': ip_match.group(1), 'mac': mac_match.group(0).lower().replace('-', ':'),
                                'source': 'arp'})
        return devices

    @staticmethod
    def filter_to_network_range(devices, network_range):
        """Keep only discovered devices whose IP lies inside network_range."""
        try:
            network = ipaddress.ip_network(network_range, strict=False)
        except ValueError:
            logger.warning(f"Invalid network range {network_range!r}; not filtering discovered devices")
            return devices
        kept, dropped = [], 0
        for info in devices:
            try:
                if ipaddress.ip_address(info['ip']) in network:
                    kept.append(info)
                else:
                    dropped += 1
            except (KeyError, ValueError):
                dropped += 1
        if dropped:
            logger.debug(f"Ignored {dropped} discovered address(es) outside {network_range}")
        return kept

    def is_sensitive_device(self, device_info):
        """Check if device should be scanned less frequently or excluded"""
        sensitive_patterns = [
            # IoT devices that may be sensitive to scanning
            'ring', 'nest', 'wyze', 'arlo', 'roku', 'chromecast',
            'echo', 'alexa', 'thermostat', 'camera', 'sensor',
            'bulb', 'switch', 'plug', 'doorbell', 'apple-tv',
            # Manufacturers known for IoT devices
            'amazon', 'google', 'nest labs', 'ring inc', 'wyze labs'
        ]

        device_name = device_info.get('hostname', '').lower()
        device_vendor = device_info.get('vendor', '').lower()

        for pattern in sensitive_patterns:
            if pattern in device_name or pattern in device_vendor:
                return True
        return False

    def _get_excluded_device_ips(self):
        """Get list of device IPs that should be excluded from nmap scanning"""
        excluded_ips = []
        try:
            with self.app.app_context():
                # Get printers and other sensitive device types
                sensitive_types = ['printer']

                # Query for devices with sensitive types
                sensitive_devices = Device.query.filter(
                    Device.device_type.in_(sensitive_types)
                ).all()

                for device in sensitive_devices:
                    if device.ip_address:
                        excluded_ips.append(device.ip_address)
                        logger.debug(f"Excluding {device.device_type} device from nmap scan: {device.ip_address}")

                # Also check for user-configured exclusions
                excluded_config = self.get_config_value('scan_excluded_ips', '')
                if excluded_config:
                    # Parse comma-separated IP list
                    for ip in excluded_config.split(','):
                        ip = ip.strip()
                        if ip and ip not in excluded_ips:
                            excluded_ips.append(ip)
                            logger.debug(f"Excluding user-configured IP from nmap scan: {ip}")

        except Exception as e:
            logger.error(f"Error getting excluded device IPs: {e}")

        return excluded_ips

    def _get_scan_targets_excluding_ips(self, network_range, excluded_ips):
        """Generate scan targets from network range while excluding specific IPs"""
        scan_targets = []
        try:
            import ipaddress

            # Parse the network range
            network = ipaddress.IPv4Network(network_range, strict=False)

            # For small networks (< 50 hosts), scan individual IPs
            # For larger networks, use subnet exclusion where possible
            if network.num_addresses <= 50:
                # Generate individual IP list, excluding the ones we want to skip
                for ip in network.hosts():
                    ip_str = str(ip)
                    if ip_str not in excluded_ips:
                        scan_targets.append(ip_str)
            else:
                # For larger networks, use the full range and rely on nmap's built-in exclusion
                # This is less precise but more efficient for large networks
                scan_targets.append(network_range)
                logger.warning(f"Large network detected ({network.num_addresses} addresses), using range scan with post-processing exclusion")

        except Exception as e:
            logger.error(f"Error processing network range exclusions: {e}")
            # Fallback to original network range
            scan_targets.append(network_range)

        return scan_targets

    def nmap_scan(self, network_range):
        """Perform nmap scan to discover devices, excluding sensitive devices like printers"""
        devices = []
        try:
            # Get list of printer IPs to exclude from nmap scanning
            excluded_ips = self._get_excluded_device_ips()

            if excluded_ips:
                logger.info(f"Excluding {len(excluded_ips)} sensitive devices from nmap scan: {', '.join(excluded_ips)}")

            # If we have devices to exclude, we need to scan individual IPs or subnets
            if excluded_ips and '/' in network_range:
                # Parse network range and exclude specific IPs
                scan_targets = self._get_scan_targets_excluding_ips(network_range, excluded_ips)
                if not scan_targets:
                    logger.info("All devices in network range are excluded, skipping nmap scan")
                    return devices
                scan_hosts = ','.join(scan_targets)
            else:
                scan_hosts = network_range

            logger.info(f"Starting gentle nmap scan of network (excluding sensitive devices)")

            # Use gentle nmap ping scan optimized for home networks
            # -sn: Ping scan only (no port scan)
            # -T2: Polite timing (slower but less aggressive)
            # --max-rtt-timeout 2000ms: Allow slower devices more time to respond
            # --max-retries 1: Reduce retries to minimize network traffic
            scan_result = self.nm.scan(hosts=scan_hosts, arguments='-sn -T2 --max-rtt-timeout 2000ms --max-retries 1')

            for host in scan_result['scan']:
                host_info = scan_result['scan'][host]

                # Skip excluded IPs (double-check in case they somehow got scanned)
                if host in excluded_ips:
                    logger.debug(f"Filtering out excluded IP from nmap results: {host}")
                    continue

                if host_info['status']['state'] == 'up':
                    device_info = {
                        'ip': host,
                        'mac': None,
                        'hostname': None,
                        'vendor': None,
                        'source': 'nmap'
                    }

                    # Get MAC address if available
                    if 'addresses' in host_info and 'mac' in host_info['addresses']:
                        device_info['mac'] = host_info['addresses']['mac'].lower()

                    # Get hostname if available
                    if host_info.get('hostnames'):
                        device_info['hostname'] = host_info['hostnames'][0]['name']

                    devices.append(device_info)

        except Exception as e:
            if self._stop_event.wait(self.STOP_GRACE):
                # SIGTERM killed nmap; python-nmap's message is the half-written XML
                logger.info("nmap scan cut short by a stop")
                return []
            self._sweep_failed = True
            logger.error(f"Error during nmap scan: {e}")

        return devices

    def resolve_hostname(self, ip):
        """Resolve hostname for IP address"""
        try:
            import socket
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except socket.herror:
            # Host not found - this is expected for many IPs
            return None
        except socket.gaierror as e:
            logger.debug(f"DNS resolution failed for {ip}: {e}")
            return None
        except Exception as e:
            logger.warning(f"Unexpected error resolving hostname for {ip}: {e}")
            return None

    def get_mac_vendor(self, mac):
        """Vendor from the MAC OUI; None for randomized (locally administered) MACs,
        which resolve to junk like 'MS-NLB-PhysServer-27'."""
        from monitoring.device_classifier import is_locally_administered
        if not mac or is_locally_administered(mac):
            return None
        try:
            return self.mac_parser.get_manuf(mac)
        except Exception as e:
            logger.debug(f"Failed to get vendor for MAC {mac}: {e}")
            return None

    def enrich_identity(self, ip, mac=None):
        """Best-effort extra identity for one address: mDNS hostname + service list, and a
        DHCP-lease hostname when DHCP_LEASES_FILE is set. Budgeted per scan so a large
        network does not add minutes to discovery. Returns {'hostname', 'services'}."""
        from monitoring.mdns import query_mdns, read_dhcp_leases
        info = {'hostname': None, 'services': []}
        if mac and Config.DHCP_LEASES_FILE:
            if self._dhcp_leases is None:
                self._dhcp_leases = read_dhcp_leases(Config.DHCP_LEASES_FILE)
            info['hostname'] = self._dhcp_leases.get(mac.lower())
        if ip and self._mdns_budget > 0:
            self._mdns_budget -= 1
            probe = query_mdns(ip)
            info['hostname'] = info['hostname'] or probe.get('hostname')
            info['services'] = probe.get('services') or []
        return info

    def _adopt_rotated_mac(self, ip, mac, hostname, trusted=False):
        """Find the existing row that a new MAC belongs to, or None (then it is a new device).

        Candidates share ``identity_key(hostname)``. Rules, each failure meaning "new row":
        - no hostname: nothing to match on;
        - two or more candidates already have real MACs: the name is a product name shared
          by several units (Sonos, Google Home, Espressif) and is never merged on;
        - a real new MAC may only adopt rows whose MAC is missing or randomized;
        - a randomized new MAC may adopt such rows, or one real-MAC row that is not
          currently present (the phone switched from its hardware MAC to a private one);
        - a name that came only from reverse DNS (trusted=False) must also match the
          candidate's last IP (or the candidate has none) and the candidate must be absent;
        - exactly one candidate must remain.
        The adoption is recorded in device_ip_history (change_source='mac_rotation'), and an
        adopted row that was unmonitored (archived, or its IP cleared by a conflict) is monitored again.
        """
        from constants import DEVICE_DOWN_AFTER_SECONDS
        from monitoring.device_classifier import identity_key, is_locally_administered
        key = identity_key(hostname)
        if not key or not mac:
            return None
        rows = [d for d in Device.query.filter(Device.hostname.isnot(None)).all()
                if identity_key(d.hostname) == key and d.mac_address != mac]
        if not rows:
            return None
        real = [d for d in rows if d.mac_address and not is_locally_administered(d.mac_address)]
        if len(real) >= 2:
            logger.debug(f"{key}: {len(real)} units share this name; not adopting {mac}")
            return None
        present_cutoff = datetime.utcnow() - timedelta(seconds=DEVICE_DOWN_AFTER_SECONDS)

        def absent(d):
            return d.last_seen is None or d.last_seen < present_cutoff

        new_is_random = is_locally_administered(mac)
        candidates = []
        for d in rows:
            d_random = not d.mac_address or is_locally_administered(d.mac_address)
            if not d_random and not new_is_random:
                continue                    # two real MACs: two devices
            if not d_random and not absent(d):
                continue                    # real-MAC row is still answering: a different unit
            if not trusted and (not absent(d) or (d.ip_address and d.ip_address != ip)):
                continue                    # reverse-DNS names are weak evidence
            candidates.append(d)
        if len(candidates) != 1:
            if candidates:
                logger.debug(f"{key}: {len(candidates)} possible rows for {mac}; not adopting")
            return None
        device = candidates[0]
        old_mac = device.mac_address
        conflict = Device.query.filter(Device.ip_address == ip, Device.id != device.id).first()
        if conflict is not None:
            logger.info(f"Clearing IP {ip} from device {conflict.id} so {device.display_name} can take it")
            conflict.ip_address = None
            conflict.is_monitored = False
            conflict.updated_at = datetime.utcnow()
            db.session.flush()
        db.session.add(DeviceIpHistory(device_id=device.id, old_ip_address=device.ip_address, new_ip_address=ip,
                                       change_source='mac_rotation', notes=f'MAC {old_mac} -> {mac}'))
        device.mac_address = mac
        device.ip_address = ip
        device.vendor = self.get_mac_vendor(mac)
        device.updated_at = datetime.utcnow()
        logger.info(f"Adopted rotated MAC for {device.display_name}: {old_mac} -> {mac} at {ip}")
        # shortcut: a row the user switched off is switched back on too when its MAC rotates;
        # store why monitoring was switched off if that ever matters.
        if not device.is_monitored:
            device.is_monitored = True
            logger.info(f"Adopted device {device.display_name} was unmonitored; resuming monitoring")
        return device

    def reclassify(self, include_all=False, device_ids=None):
        """Re-run classification over stored devices (unknown / untyped ones by default;
        ``device_ids`` limits it to those rows whatever their current type).

        Returns {'checked', 'changed', 'changes': [(id, old, new)], 'by_type': {...}}.
        Must run inside an app context; commits.
        """
        query = Device.query
        if device_ids:
            query = query.filter(Device.id.in_(list(device_ids)))
        elif not include_all:
            query = query.filter((Device.device_type == None) | (Device.device_type == 'unknown'))
        candidates = query.all()
        changes = []
        for device in candidates:
            new_type = self.classify_device_type({
                'hostname': device.hostname, 'vendor': device.vendor, 'mac': device.mac_address,
                'ip': device.ip_address, 'services': device.mdns_service_list,
            })
            if new_type != 'unknown' and new_type != (device.device_type or 'unknown'):
                changes.append((device.id, device.device_type, new_type))
                device.device_type = new_type
                device.updated_at = datetime.utcnow()
        db.session.commit()
        by_type = {(t or 'unknown'): n for t, n in
                   db.session.query(Device.device_type, db.func.count(Device.id)).group_by(Device.device_type).all()}
        return {'checked': len(candidates), 'changed': len(changes), 'changes': changes, 'by_type': by_type}

    def classify_device_type(self, device_info):
        """Classify from hostname, vendor, MAC and mDNS services (monitoring/device_classifier.py)."""
        from monitoring.device_classifier import classify
        return classify(hostname=device_info.get('hostname'), vendor=device_info.get('vendor'),
                        mac=device_info.get('mac'), services=device_info.get('services'))

    def scan_network(self, *, background=False):
        """Start a scan and return its initial state, or False when the scanner is busy."""
        if not self._scan_lock.acquire(blocking=False):
            return False
        timestamp = datetime.utcnow().isoformat() + 'Z'
        accepted = self._scan_status = {
            'scan_id': time.time(),
            'status': 'running',
            'source': 'manual' if background else 'automatic',
            'phase': 'starting',
            'phase_label': 'Starting discovery',
            'started_at': timestamp,
            'updated_at': timestamp,
            'finished_at': None,
            'devices_found': 0,
            'new_devices': 0,
            'devices_processed': None,
            'message': None,
        }
        if background:
            try:
                threading.Thread(target=self._run_scan, kwargs={'manual': True},
                                 name='ManualNetworkScan', daemon=True).start()
            except BaseException:
                self._finish_scan('failed', 'Scan failed', 'Could not start discovery.')
                self._scan_lock.release()
                raise
        else:
            self._run_scan()
        return accepted.copy()

    def _run_scan(self, *, manual=False):
        try:
            if self._stop_event.is_set():
                self._finish_scan('interrupted', 'Scan interrupted', 'Discovery stopped before completion.')
                return
            if manual:
                self._emit_scan_event('scan_started', message='Network scan initiated')
            count = self._scan_network()
            if count is None:
                self._finish_scan('interrupted', 'Scan interrupted', 'Discovery stopped before completion.')
                return

            new_devices = len(self._new_devices_found)
            if self._sweep_failed:
                status = 'partial'
                label = 'Scan finished with partial results'
                message = 'The network sweep failed. Results are from the neighbor table and any hosts the sweep returned.'
            else:
                status = 'completed'
                label = 'Scan completed successfully!'
                message = None
            self._finish_scan(status, label, message, devices_found=count, new_devices=new_devices,
                              devices_processed=count)
            self._emit_scan_event('scan_progress', progress=100, stage=label, devices_found=count,
                                  new_devices=new_devices)
            if manual:
                self._emit_scan_event('scan_completed', devices_found=count, message=label)
        except Exception:
            logger.exception("Error during network scan")
            message = 'Network scan failed. Check the service log for details.'
            self._finish_scan('failed', 'Scan failed', message, new_devices=0)
            self._emit_scan_event('scan_error', error=message)
            if not manual:
                raise
        finally:
            self._scan_lock.release()

    def _scan_network(self):
        logger.info("Starting network discovery scan")
        self._mdns_budget = 40
        self._dhcp_leases = None
        self._sweep_failed = False

        # Keep the initial read separate from the write transaction and the sweep.
        with self.app.app_context():
            self._devices_before_scan = {d.mac_address or d.ip_address for d in Device.query.all()}
        self._new_devices_found = []
        self._emit_scan_progress('starting', 5, 'Initializing scan...')

        # Get network range from database configuration
        network_range = self.get_config_value('network_range', Config.NETWORK_RANGE)
        logger.info(f"Using network range: {network_range}")

        # Get devices from ARP table (faster). The ARP cache also holds
        # neighbours on other interfaces (Docker/libvirt bridges, VPNs);
        # only the configured LAN range is monitored.
        self._emit_scan_progress('neighbor_table', 15, 'Checking the neighbor table')
        arp_devices = self.filter_to_network_range(self.get_arp_table(), network_range)
        logger.info(f"Found {len(arp_devices)} devices in ARP table within {network_range}")

        # Merge with nmap scan results
        self._emit_scan_progress('sweep', 30, 'Sweeping the network', len(arp_devices))
        nmap_devices = self.nmap_scan(network_range)
        if self._stop_event.is_set():
            # request_stop: the sweep was cut short, so record and announce nothing
            logger.info("Network scan interrupted by a stop: nothing recorded")
            return
        logger.info(f"Found {len(nmap_devices)} devices with nmap scan")
        self._emit_scan_progress('merge', 60, 'Merging scan results', len(nmap_devices))

        # Combine and deduplicate devices
        all_devices = {}

        # Add ARP devices
        for device in arp_devices:
            all_devices[device['ip']] = device

        # Add nmap devices (may override ARP info)
        for device in nmap_devices:
            if device['ip'] in all_devices:
                # Merge information
                all_devices[device['ip']].update({k: v for k, v in device.items() if v})
            else:
                all_devices[device['ip']] = device

        with self.app.app_context(), db.session.begin():
            # Process each discovered device
            self._emit_scan_progress('process', 75, 'Processing discovered devices', len(all_devices),
                                     devices_processed=0)
            for i, device_info in enumerate(all_devices.values()):
                self.process_discovered_device(device_info)

                # Update progress for device processing
                if i % 5 == 0:  # Update every 5 devices to avoid too many emissions
                    progress = 75 + (i / len(all_devices)) * 15  # From 75% to 90%
                    self._emit_scan_progress('process', progress, 'Processing discovered devices',
                                             len(all_devices), len(self._new_devices_found), devices_processed=i + 1)

            self._emit_scan_progress('save', 90, 'Saving device results', len(all_devices), len(self._new_devices_found))

        try:
            from services.query_cache import invalidate_device_cache
            invalidate_device_cache()
        except Exception:
            logger.exception('Could not refresh the device cache after discovery')
        logger.info(f"Network scan completed. Processed {len(all_devices)} devices")
        self._emit_scan_progress('finalize', 95, 'Finalizing results', len(all_devices), len(self._new_devices_found))
        self._notify_scan_results(len(all_devices))
        return len(all_devices)

    def process_discovered_device(self, device_info):
        """Process a discovered device and update database using MAC-based identification"""
        try:
            ip = device_info['ip']
            from services.device_counts import ip_in_range, parse_network
            in_range = ip_in_range(ip, parse_network(self.get_config_value('network_range', Config.NETWORK_RANGE)))
            mac = device_info.get('mac')

            device = None
            ip_changed = False
            had_no_ip = False  # the row's address had been cleared, by a conflict with another MAC
            is_new_device = False

            # MAC-based device identification (primary method)
            if mac:
                # Look up device by MAC address first
                device = Device.query.filter_by(mac_address=mac).first()

                if device:
                    # Device exists - check if IP has changed
                    if device.ip_address != ip:
                        old_ip = device.ip_address
                        had_no_ip = old_ip is None
                        logger.info(f"Device MAC {mac} IP changed: {old_ip} -> {ip}")

                        # Check if another device already has this IP
                        existing_device_with_ip = Device.query.filter_by(ip_address=ip).first()

                        if existing_device_with_ip and existing_device_with_ip.id != device.id:
                            logger.warning(f"IP conflict detected: {ip} is already used by device {existing_device_with_ip.id}")

                            # Resolve conflict: if the other device has no MAC or different MAC,
                            # it's likely a stale entry, so clear its IP
                            if not existing_device_with_ip.mac_address or existing_device_with_ip.mac_address != mac:
                                logger.info(f"Clearing IP from stale device {existing_device_with_ip.id}")
                                existing_device_with_ip.ip_address = None
                                existing_device_with_ip.updated_at = datetime.utcnow()
                                existing_device_with_ip.is_monitored = False  # no address to ping until seen again
                                # Flush the clear before the moved device takes the address: a single
                                # flush orders UPDATEs by primary key, which tripped the UNIQUE index.
                                db.session.flush()
                            else:
                                # Both devices have the same MAC - this shouldn't happen, but skip update
                                logger.error(f"Two devices with same MAC {mac} and IP {ip} - skipping update")
                                return

                        db.session.add(DeviceIpHistory(device_id=device.id, old_ip_address=old_ip, new_ip_address=ip,
                                                       change_source='network_scanner',
                                                       notes='DHCP IP address change detected during scan'))
                        device.ip_address = ip
                        ip_changed = True

            # Randomized (locally administered) MACs rotate: the same phone or laptop comes
            # back as an unknown MAC. Before treating it as new, resolve its name once and
            # look for the row it used to be. The resolved values feed the create branch
            # below so the per-scan probe budget is unchanged.
            resolved = None
            if not device and mac:
                hostname = device_info.get('hostname') or self.resolve_hostname(ip)
                extra = self.enrich_identity(ip, mac)
                resolved = {'hostname': hostname or extra['hostname'], 'services': extra['services'],
                            'trusted': bool(device_info.get('hostname') or extra['hostname'])}
                if mac:
                    device = self._adopt_rotated_mac(ip, mac, resolved['hostname'], trusted=resolved['trusted'])

            # Fallback: IP-based lookup for devices without MAC
            if not device:
                device = Device.query.filter_by(ip_address=ip).first()

                if device and mac and device.mac_address and device.mac_address != mac:
                    # Different hardware on a reused address (DHCP): this is a NEW device.
                    # Treating it as the old record merged unrelated devices and resurrected
                    # archived ones. The creation path below clears the stale device's IP.
                    logger.info(f"IP {ip} now belongs to MAC {mac} (was {device.mac_address}); treating as new device")
                    device = None
                elif device and mac and not device.mac_address:
                    # If we found a device by IP but now have a MAC, update it
                    device.mac_address = mac
                    logger.info(f"Added MAC address {mac} to existing device {device.display_name}")

            if device:
                # Update existing device
                updated = ip_changed  # IP change already counts as an update

                # Update MAC if we didn't have one before
                if mac and not device.mac_address:
                    device.mac_address = mac
                    updated = True

                # Update hostname if provided and different
                if device_info.get('hostname') and device.hostname != device_info['hostname']:
                    device.hostname = device_info['hostname']
                    updated = True
                if resolved:
                    if resolved['hostname'] and not device.hostname:
                        device.hostname = resolved['hostname']
                        updated = True
                    if resolved['services'] and not device.mdns_services:
                        device.mdns_services = ','.join(resolved['services'])[:500]
                        updated = True

                # Resolve hostname if we don't have one
                if not device.hostname:
                    hostname = self.resolve_hostname(ip)
                    if hostname:
                        device.hostname = hostname
                        updated = True

                # Get vendor info if we have MAC but no vendor
                if device.mac_address and not device.vendor:
                    vendor = self.get_mac_vendor(device.mac_address)
                    if vendor:
                        device.vendor = vendor
                        updated = True

                # Devices created before their hostname resolved stay 'unknown' forever
                # unless re-classified; probe mDNS for the ones we still cannot name.
                if device.device_type in (None, 'unknown'):
                    if not device.mdns_services and (not device.hostname or not device.vendor):
                        extra = self.enrich_identity(ip, device.mac_address)
                        if extra['hostname'] and not device.hostname:
                            device.hostname = extra['hostname']
                            updated = True
                        if extra['services']:
                            device.mdns_services = ','.join(extra['services'])[:500]
                            updated = True
                    device_type = self.classify_device_type({
                        'hostname': device.hostname,
                        'vendor': device.vendor,
                        'mac': device.mac_address,
                        'ip': device.ip_address,
                        'services': device.mdns_service_list,
                    })
                    if device_type != (device.device_type or 'unknown'):
                        device.device_type = device_type
                        updated = True

                # A device that was archived for staleness (is_monitored=False with an old
                # last_seen) has just reappeared on the network: resume monitoring it.
                # Devices the user disabled while they stayed online keep a fresh
                # last_seen from scans, so they are not affected.
                if not device.is_monitored and device.last_seen is not None and in_range:
                    stale_days = int(self.get_config_value('stale_device_days', Config.STALE_DEVICE_DAYS))
                    if device.last_seen < datetime.utcnow() - timedelta(days=stale_days):
                        logger.info(f"Stale device {device.display_name} ({ip}) is back; resuming monitoring")
                        device.is_monitored = True
                        updated = True
                # The conflict paths clear a row's IP and monitoring when another MAC takes its
                # address; resume it when its MAC turns up again, however recently it was seen.
                # shortcut: a row the user switched off that later lost its address resumes too;
                # store why monitoring was switched off if that ever matters.
                if not device.is_monitored and had_no_ip and in_range:
                    logger.info(f"Device {device.display_name} is back on {ip} after losing its address; "
                                f"resuming monitoring")
                    device.is_monitored = True
                    updated = True

                device.last_seen = datetime.utcnow()

                if updated:
                    device.updated_at = datetime.utcnow()

            else:
                # Create new device (identity was resolved above, before the adoption check)
                is_new_device = True
                if resolved is None:
                    hostname = device_info.get('hostname') or self.resolve_hostname(ip)
                    extra = self.enrich_identity(ip, mac)
                    resolved = {'hostname': hostname or extra['hostname'], 'services': extra['services']}
                hostname = resolved['hostname']
                vendor = self.get_mac_vendor(mac) if mac else None
                mdns_services = ','.join(resolved['services'])[:500] if resolved['services'] else None

                device_type = self.classify_device_type({
                    'hostname': hostname,
                    'vendor': vendor,
                    'mac': mac,
                    'ip': ip,
                    'services': resolved['services'],
                })

                # Check if another device already has this IP (collision handling)
                existing_ip_device = Device.query.filter_by(ip_address=ip).first()
                if existing_ip_device:
                    logger.warning(f"IP {ip} already exists for device {existing_ip_device.id}. Resolving conflict...")

                    # If existing device has no MAC or different MAC, clear its IP
                    if not existing_ip_device.mac_address or (mac and existing_ip_device.mac_address != mac):
                        logger.info(f"Clearing IP from existing device {existing_ip_device.id} to resolve conflict")
                        existing_ip_device.ip_address = None
                        existing_ip_device.updated_at = datetime.utcnow()
                        existing_ip_device.is_monitored = False  # no address to ping until seen again
                        db.session.flush()  # see the MAC-path comment above: clear before the INSERT takes the address
                    else:
                        # Both have same IP/MAC - this is a duplicate, skip creation
                        logger.error(f"Duplicate device detected: IP {ip}, MAC {mac} - skipping creation")
                        return

                device = Device(
                    ip_address=ip,
                    mac_address=mac,
                    hostname=hostname,
                    vendor=vendor,
                    device_type=device_type,
                    mdns_services=mdns_services,
                    last_seen=datetime.utcnow()
                )

                db.session.add(device)
                db.session.flush()  # Ensure device has an ID for rule engine

                if mac:
                    logger.info(f"Added new device: {ip} (MAC: {mac}) ({hostname or 'unknown'})")
                else:
                    logger.warning(f"Added new device without MAC: {ip} ({hostname or 'unknown'}) - may create duplicates")

                # Track new device for notifications (use MAC if available, otherwise IP)
                device_key = mac if mac else ip
                if device_key not in self._devices_before_scan:
                    self._new_devices_found.append({
                        'ip': ip,
                        'mac': mac,
                        'hostname': hostname,
                        'device_type': device_type,
                        'vendor': vendor
                    })

            # Don't commit here - let the scan_network method handle batch commits

            # Log significant events
            if ip_changed:
                logger.info(f"Device {device.display_name} (MAC: {mac}) changed IP address")
            if is_new_device and not mac:
                logger.warning(f"New device {device.display_name} has no MAC address - consider re-scanning")

        except Exception as e:
            logger.error(f"Error processing device {device_info.get('ip')} (MAC: {device_info.get('mac')}): {e}")
            raise

    def _notify_scan_results(self, total_devices):
        """Record a new_device alert per device first seen in this scan, and announce the scan.

        Alerts go through AlertManager.create_alert (dedup, suppression, notification
        policy); the first five new devices may push, the rest are recorded silently.
        The "scan complete" push is off unless Settings enables notify_scan_complete.
        """
        try:
            with self.app.app_context():
                manager = getattr(self.app, 'alert_manager', None)
                new_device_count = len(self._new_devices_found)
                if manager is not None:
                    for index, info in enumerate(self._new_devices_found):
                        try:
                            device = None
                            if info.get('mac'):
                                device = Device.query.filter_by(mac_address=info['mac']).first()
                            if device is None and info.get('ip'):
                                device = Device.query.filter_by(ip_address=info['ip']).first()
                            if device is None:
                                continue
                            label = info.get('hostname') or info.get('ip')
                            manager.create_alert(
                                device.id, 'new_device', 'info',
                                f"New device joined the network: {label} ({info.get('ip')}, {info.get('device_type') or 'unknown type'})",
                                notify=index < 5)
                        except Exception as e:
                            logger.debug(f"Could not record new-device alert for {info.get('ip')}: {e}")

                if not self._sweep_failed and NotificationPolicy.load().allows_event('scan_complete'):
                    push_service.update_config_from_database()
                    if push_service.send_network_scan_complete(new_devices=new_device_count, total_devices=total_devices,
                                                               dashboard_url=f"{Config.BASE_URL}"):
                        logger.info(f"Sent scan completion notification: {new_device_count} new, {total_devices} total")
        except Exception as e:
            logger.error(f"Error sending scan notifications: {e}")

    def start_continuous_scan(self):
        """Start continuous network scanning"""
        try:
            self.is_running = True

            logger.info("Starting continuous network scanning")

            # Perform initial scan
            self.scan_network()
        except Exception as e:
            logger.error(f"SCANNER STARTUP ERROR: {e}")
            import traceback
            logger.error(f"SCANNER TRACEBACK: {traceback.format_exc()}")

        # Continue scanning at adaptive intervals
        from core.health import record_heartbeat
        while not self._stop_event.is_set():
            record_heartbeat('NetworkScanner')
            try:
                scan_interval = self.get_adaptive_scan_interval()
                logger.info(f"Next network scan in {scan_interval} seconds")
                self._stop_event.wait(scan_interval)
                if not self._stop_event.is_set():
                    self.scan_network()
            except Exception as e:
                logger.error(f"Error in continuous scan loop: {e}")
                time.sleep(60)  # Wait before retrying

        self.is_running = False
        logger.info("Network scanning stopped")

    def stop(self):
        """Stop the network scanner"""
        logger.info("Stopping network scanner")
        self._stop_event.set()
        self.is_running = False

    def request_stop(self):
        """Begin a stop from a SIGTERM handler (core/shutdown.py): only sets the event, with no logging and no lock
        of its own. systemd's SIGTERM also kills a running nmap sweep; nmap_scan then knows why it failed, and
        scan_network records nothing of the cut-short scan."""
        self._stop_event.set()
