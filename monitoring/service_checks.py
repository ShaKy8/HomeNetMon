"""One resolver check and one optional LAN HTTP check, scheduled by WanMonitor."""

import http.client
import re
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

import dns.exception
import dns.resolver

from core.host_policy import lan_service_url_problem
from models import Configuration
from services.device_counts import current_network_range

CHECK_INTERVAL = 120
CHECK_TIMEOUT = 2.0
DNS_KEY = 'service_check_dns_name'
HTTP_KEY = 'service_check_http_url'
DEFAULT_DNS_NAME = 'example.com'
DNS_NAME_ERROR = 'Enter a DNS hostname, such as example.com.'
_HOST_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', re.IGNORECASE | re.ASCII)
_HTTP_STATUS = re.compile(rb'HTTP/1\.[01] ([1-5][0-9]{2})(?: |\r?$)')


def valid_dns_name(value):
    if not isinstance(value, str):
        return False
    name = value.removesuffix('.')
    return 0 < len(name) <= 253 and all(_HOST_LABEL.fullmatch(label) for label in name.split('.'))


def read_settings():
    rows = {row.key: (row.value, row.version) for row in Configuration.query.filter(
        Configuration.key.in_((DNS_KEY, HTTP_KEY))
    )}
    return (rows.get(DNS_KEY, (DEFAULT_DNS_NAME, 0)), rows.get(HTTP_KEY, ('', 0)), current_network_range())


def check_dns(name):
    try:
        dns.resolver.resolve(name, 'A', lifetime=CHECK_TIMEOUT, search=False)
        return True, 'Resolved an IPv4 address'
    except dns.resolver.NXDOMAIN:
        return False, 'Hostname does not exist'
    except dns.resolver.NoAnswer:
        return False, 'No IPv4 address returned'
    except dns.exception.Timeout:
        return False, 'DNS query timed out'
    except (dns.exception.DNSException, OSError):
        return False, 'DNS query failed'


def check_http(url):
    """Ask the validated address once and read only the response status line."""
    parsed = urlsplit(url)
    tls = ssl.create_default_context() if parsed.scheme == 'https' else None
    port = parsed.port or (443 if tls else 80)
    connection = http.client.HTTPConnection(parsed.hostname, port, timeout=CHECK_TIMEOUT)
    request_target = parsed.path or '/'
    if parsed.query:
        request_target += '?' + parsed.query
    deadline = time.monotonic() + CHECK_TIMEOUT

    def set_remaining_timeout():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        connection.sock.settimeout(remaining)

    try:
        connection.connect()
        if tls:
            set_remaining_timeout()
            connection.sock = tls.wrap_socket(connection.sock, server_hostname=parsed.hostname)
        set_remaining_timeout()
        connection.request('GET', request_target, headers={'Connection': 'close', 'Host': parsed.netloc})

        # A read timeout alone lets a peer keep the monitor busy by trickling bytes.
        line = b''
        while len(line) < 1024:
            set_remaining_timeout()
            chunk = connection.sock.recv(1024 - len(line))
            if not chunk:
                break
            line += chunk
            if b'\n' in line:
                match = _HTTP_STATUS.match(line.split(b'\n', 1)[0])
                if match:
                    code = int(match.group(1))
                    return 200 <= code < 300, f'HTTP {code}'
                break
        return False, 'Invalid HTTP response'
    except TimeoutError:
        return False, 'HTTP request timed out'
    except ssl.SSLCertVerificationError:
        return False, 'HTTPS certificate does not match or is untrusted'
    except (OSError, http.client.HTTPException):
        return False, 'HTTP connection failed'
    finally:
        connection.close()


def _result(check, target):
    up, detail = check(target)
    return {'up': up, 'checked_at': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'), 'detail': detail}


class ServiceChecks:
    def __init__(self):
        self._results = {}

    def run(self, settings, stop_event):
        dns_setting, http_setting, network_range = settings
        dns_name, http_url = dns_setting[0], http_setting[0]
        results = {}
        if valid_dns_name(dns_name) and not stop_event.is_set():
            results['dns'] = (dns_setting, _result(check_dns, dns_name))
        if http_url and not lan_service_url_problem(http_url, network_range) and not stop_event.is_set():
            results['http'] = ((http_setting, network_range), _result(check_http, http_url))
        self._results = results

    def snapshot(self):
        dns_setting, http_setting, network_range = read_settings()
        http_problem = lan_service_url_problem(http_setting[0], network_range) if http_setting[0] else None
        results = self._results
        checks = {}
        for name, setting in (('dns', dns_setting), ('http', (http_setting, network_range))):
            previous_setting, result = results.get(name, (None, None))
            checks[name] = result if previous_setting == setting else None
        return {
            'dns_name': dns_setting[0], 'http_url': http_setting[0], 'http_problem': http_problem,
            'check_interval': CHECK_INTERVAL, 'checks': checks,
        }
