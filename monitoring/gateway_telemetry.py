"""Read a small, fixed set of UPnP IGD counters from an opted-in gateway."""

from datetime import datetime, timedelta, timezone
from io import BytesIO
import http.client
import ipaddress
import re
import socket
import time
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree

from constants import APP_VERSION


_SERVICE = 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1'
_DEVICE = 'urn:schemas-upnp-org:device:InternetGatewayDevice:'
_SOAP = 'http://schemas.xmlsoap.org/soap/envelope/'
_REQUEST_TIMEOUT = 1.3
_POLL_TIMEOUT = 6.0
_MAX_RESPONSE = 65_536
_PRIVATE = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
_ACTIONS = {
    'GetCommonLinkProperties': {
        'NewPhysicalLinkStatus': 'physical_link',
        'NewLayer1DownstreamMaxBitRate': 'max_downstream_bps',
        'NewLayer1UpstreamMaxBitRate': 'max_upstream_bps',
    },
    'GetTotalBytesReceived': {'NewTotalBytesReceived': 'rx_bytes'},
    'GetTotalBytesSent': {'NewTotalBytesSent': 'tx_bytes'},
}
_FIELDS = {field: None for fields in _ACTIONS.values() for field in fields.values()}


def _private_ipv4(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        return None
    return str(address) if any(address in network for network in _PRIVATE) else None


def _same_peer_url(value, gateway):
    if not value or len(value) > 2048 or '\\' in value or any(not 33 <= ord(char) <= 126 for char in value):
        return None
    try:
        url = urlsplit(value)
        port = url.port
    except ValueError:
        return None
    peer = gateway if port is None else f'{gateway}:{port}'
    if url.scheme != 'http' or url.netloc != peer or url.fragment or port == 0:
        return None
    return url


def _remaining(deadline, stop):
    remaining = deadline - time.monotonic()
    if stop.is_set() or remaining <= 0:
        raise TimeoutError
    return remaining


def _discover(gateway, deadline, stop):
    deadline = min(deadline, time.monotonic() + _REQUEST_TIMEOUT)
    message = (f'M-SEARCH * HTTP/1.1\r\nHOST: {gateway}:1900\r\nMAN: "ssdp:discover"\r\n'
               f'ST: {_SERVICE}\r\nUSER-AGENT: Linux/1.0 UPnP/2.0 HomeNetMon/{APP_VERSION}\r\n\r\n').encode('ascii')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(_remaining(deadline, stop))
        sock.sendto(message, (gateway, 1900))
        while True:
            sock.settimeout(_remaining(deadline, stop))
            data, peer = sock.recvfrom(4097)
            if peer[0] != gateway or len(data) > 4096:
                continue
            status, *lines = data.decode('latin-1').split('\r\n')
            if not re.fullmatch(r'HTTP/1\.[01] 200(?: .*)?', status):
                continue
            headers = {key.lower(): value.strip() for key, separator, value in (line.partition(':') for line in lines)
                       if separator}
            location = headers.get('location')
            if headers.get('st') == _SERVICE and _same_peer_url(location, gateway):
                return location


class _BufferedResponseSocket:
    def __init__(self, content):
        self.content = content

    def makefile(self, *args):
        return BytesIO(self.content)


def _read_http(gateway, url, deadline, stop, action=None):
    """Connect directly and parse a bounded response in memory under a wall-clock deadline."""
    url = _same_peer_url(url, gateway)
    if url is None or (action is not None and action not in _ACTIONS):
        raise ValueError('Invalid gateway request')
    deadline = min(deadline, time.monotonic() + _REQUEST_TIMEOUT)
    connection = http.client.HTTPConnection(gateway, url.port or 80, timeout=_remaining(deadline, stop))
    headers = {'Connection': 'close'}
    body = None
    if action is not None:
        headers['SOAPAction'] = f'"{_SERVICE}#{action}"'
        headers['Content-Type'] = 'text/xml; charset="utf-8"'
        body = (f'<s:Envelope xmlns:s="{_SOAP}" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
                f'<s:Body><u:{action} xmlns:u="{_SERVICE}"/></s:Body></s:Envelope>').encode('utf-8')
    target = url.path or '/'
    if url.query:
        target += '?' + url.query
    try:
        connection.connect()
        connection.sock.settimeout(_remaining(deadline, stop))
        connection.request('GET' if action is None else 'POST', target, body, headers)
        data = bytearray()
        while len(data) <= _MAX_RESPONSE:
            connection.sock.settimeout(_remaining(deadline, stop))
            chunk = connection.sock.recv(min(4096, _MAX_RESPONSE + 1 - len(data)))
            if not chunk:
                with http.client.HTTPResponse(_BufferedResponseSocket(data)) as response:
                    response.begin()
                    if response.status != 200:
                        raise ValueError('Gateway did not return a success response')
                    return response.read()
            data.extend(chunk)
        raise ValueError('Gateway response exceeds size limit')
    finally:
        connection.close()


def _parse_xml(data):
    text = data.decode('utf-8')
    if '\x00' in text or '<!DOCTYPE' in text or '<!ENTITY' in text:
        raise ValueError('Disallowed gateway XML')
    return ElementTree.fromstring(text)  # noqa: S314 - bounded UTF-8 input with DTDs and entities rejected above


def _control_url(data, location, gateway):
    description = _parse_xml(data)
    device = description.find('{*}device')
    if device is None or device.findtext('{*}deviceType') not in {_DEVICE + '1', _DEVICE + '2'}:
        return None
    base = description.findtext('{*}URLBase') or location
    if not _same_peer_url(base, gateway):
        return None
    for service in device.iterfind('.//{*}service'):
        if service.findtext('{*}serviceType') == _SERVICE:
            path = service.findtext('{*}controlURL')
            control = urljoin(base, path) if path else None
            if _same_peer_url(control, gateway):
                return control
    return None


def _read_fields(data, action):
    response = _parse_xml(data).find(f'{{{_SOAP}}}Body/{{{_SERVICE}}}{action}Response')
    if response is None:
        return {}
    values = {}
    for element, field in _ACTIONS[action].items():
        value = response.findtext(f'{{*}}{element}', '').strip()
        if field == 'physical_link':
            if value in {'Up', 'Down', 'Initializing', 'Unavailable'}:
                values[field] = value
        elif re.fullmatch(r'[0-9]{1,10}', value) and int(value) <= 2**32 - 1:
            values[field] = int(value)
    return values


_PROBE_ERRORS = (OSError, ValueError, http.client.HTTPException, ElementTree.ParseError)


class GatewayTelemetry:
    def __init__(self, configured_ip):
        configured_ip = (configured_ip or '').strip()
        self.enabled = bool(configured_ip)
        self.gateway = _private_ipv4(configured_ip) if self.enabled else None
        self._control = None
        self._sample = None

    def poll(self, actual_gateway, stop):
        if self.gateway is None or self.gateway != actual_gateway or stop.is_set():
            return
        deadline = time.monotonic() + _POLL_TIMEOUT
        fields = {}
        state = 'unavailable'
        try:
            if self._control is None:
                location = _discover(self.gateway, deadline, stop)
                description = _read_http(self.gateway, location, deadline, stop)
                self._control = _control_url(description, location, self.gateway)
                if self._control is None:
                    state = 'unsupported'
            if self._control is not None:
                for action in _ACTIONS:
                    if stop.is_set() or time.monotonic() >= deadline:
                        break
                    try:
                        response = _read_http(self.gateway, self._control, deadline, stop, action)
                        fields.update(_read_fields(response, action))
                    except _PROBE_ERRORS:
                        continue
                if fields:
                    state = 'ready' if len(fields) == len(_FIELDS) else 'partial'
                else:
                    self._control = None
        except _PROBE_ERRORS:
            self._control = None
        if not stop.is_set():
            self._sample = (datetime.now(timezone.utc), state, {**_FIELDS, **fields})

    def snapshot(self, actual_gateway, *, interval):
        if not self.enabled:
            state = 'disabled'
        elif self.gateway is None:
            state = 'invalid_address'
        elif actual_gateway is None:
            state = 'awaiting_gateway'
        elif self.gateway != actual_gateway:
            state = 'gateway_mismatch'
        elif self._sample is None:
            state = 'awaiting_sample'
        else:
            checked_at, state, fields = self._sample
            if datetime.now(timezone.utc) - checked_at > timedelta(seconds=3 * interval):
                state = 'stale'
            return {'state': state, 'checked_at': checked_at.isoformat().replace('+00:00', 'Z'),
                    'source': 'UPnP IGD WANCommonInterfaceConfig:1', **fields}
        return {'state': state, 'checked_at': None, 'source': None, **_FIELDS}
