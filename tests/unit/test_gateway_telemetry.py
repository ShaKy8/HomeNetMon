from datetime import datetime, timedelta, timezone
from threading import Event
from unittest.mock import Mock

import pytest

from models import WanCheck
from monitoring import gateway_telemetry as igd


GATEWAY = '192.168.1.1'
DESCRIPTION = f'http://{GATEWAY}:5800/igd.xml'
CONTROL = f'http://{GATEWAY}:5800/soap'


def descriptor(control='/soap', base=''):
    return (f'<root xmlns="urn:schemas-upnp-org:device-1-0">{base}<device>'
            f'<deviceType>{igd._DEVICE}2</deviceType><deviceList><device><serviceList><service>'
            f'<serviceType>{igd._SERVICE}</serviceType><controlURL>{control}</controlURL>'
            '</service></serviceList></device></deviceList></device></root>').encode()


def soap(action, **fields):
    body = ''.join(f'<{key}>{value}</{key}>' for key, value in fields.items())
    return (f'<s:Envelope xmlns:s="{igd._SOAP}"><s:Body>'
            f'<u:{action}Response xmlns:u="{igd._SERVICE}">{body}</u:{action}Response>'
            '</s:Body></s:Envelope>').encode()


@pytest.mark.parametrize('configured,actual,state', [
    ('', GATEWAY, 'disabled'),
    ('127.0.0.1', '127.0.0.1', 'invalid_address'),
    ('100.100.20.30', '100.100.20.30', 'invalid_address'),
    ('8.8.8.8', '8.8.8.8', 'invalid_address'),
    (GATEWAY, None, 'awaiting_gateway'),
    (GATEWAY, '192.168.1.2', 'gateway_mismatch'),
])
def test_requires_exact_opted_in_private_gateway(monkeypatch, configured, actual, state):
    discover = Mock()
    monkeypatch.setattr(igd, '_discover', discover)
    collector = igd.GatewayTelemetry(configured)
    collector.poll(actual, Event())
    assert collector.snapshot(actual, interval=60)['state'] == state
    discover.assert_not_called()


def test_discovery_ignores_off_peer_reply_and_location(monkeypatch):
    def reply(url, peer, target=igd._SERVICE):
        payload = f'HTTP/1.1 200 OK\r\nST: {target}\r\nLOCATION: {url}\r\n\r\n'
        return payload.encode(), (peer, 1900)

    sock = Mock()
    sock.recvfrom.side_effect = [
        reply(DESCRIPTION, '192.168.1.2'),
        reply('http://192.168.1.2/igd.xml', GATEWAY),
        reply(DESCRIPTION, GATEWAY, 'ssdp:all'),
        reply(DESCRIPTION, GATEWAY),
    ]
    socket_context = Mock()
    socket_context.__enter__ = Mock(return_value=sock)
    socket_context.__exit__ = Mock()
    monkeypatch.setattr(igd.socket, 'socket', Mock(return_value=socket_context))
    assert igd._discover(GATEWAY, igd.time.monotonic() + 4, Event()) == DESCRIPTION
    payload, peer = sock.sendto.call_args.args
    assert peer == (GATEWAY, 1900)
    assert f'ST: {igd._SERVICE}\r\n'.encode() in payload
    assert b'USER-AGENT: Linux/1.0 UPnP/2.0 HomeNetMon/' in payload
    sock.sendto.assert_called_once()


@pytest.mark.parametrize('control,base', [
    ('http://192.168.1.2/soap', ''),
    ('http://example.com/soap', ''),
    ('http://0xC0A80101/soap', ''),
    ('http://127.0.0.1/soap', ''),
    ('http://user:pass@192.168.1.1/soap', ''),
    ('http://192.168.1.1:/soap', ''),
    ('/soap\\other', ''),
    ('//192.168.1.2/soap', ''),
    ('/soap', '<URLBase>http://192.168.1.2/</URLBase>'),
])
def test_description_cannot_redirect_control_to_another_peer(control, base):
    assert igd._control_url(descriptor(control, base), DESCRIPTION, GATEWAY) is None


def test_xml_requires_ordinary_utf8_without_entities():
    with pytest.raises(ValueError, match='Disallowed gateway XML'):
        igd._parse_xml(b'<!DOCTYPE x [<!ENTITY foo "small">]><x>&foo;</x>')
    with pytest.raises(ValueError):
        igd._parse_xml('<root/>'.encode('utf-16'))


def test_read_http_refuses_redirects_and_uses_one_literal_connection(monkeypatch):
    connection = Mock()
    connection.sock.recv.side_effect = [
        b'HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/internal\r\nContent-Length: 0\r\n\r\n', b'',
    ]
    constructor = Mock(return_value=connection)
    monkeypatch.setattr(igd.http.client, 'HTTPConnection', constructor)
    with pytest.raises(ValueError, match='success response'):
        igd._read_http(GATEWAY, DESCRIPTION, igd.time.monotonic() + 4, Event())
    assert constructor.call_args.args == (GATEWAY, 5800)
    constructor.assert_called_once()
    assert connection.request.call_args.args[:2] == ('GET', '/igd.xml')
    connection.close.assert_called_once()


def test_http_rejects_unapproved_soap_action_before_connecting(monkeypatch):
    constructor = Mock()
    monkeypatch.setattr(igd.http.client, 'HTTPConnection', constructor)
    with pytest.raises(ValueError, match='Invalid gateway request'):
        igd._read_http(GATEWAY, CONTROL, igd.time.monotonic() + 4, Event(), 'SetEnabledForInternet')
    constructor.assert_not_called()


def test_fixed_soap_read_accepts_chunked_response(monkeypatch):
    action = 'GetTotalBytesSent'
    body = soap(action, NewTotalBytesSent=2**32 - 1)
    raw = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
    raw += f'{len(body):x}\r\n'.encode() + body + b'\r\n0\r\n\r\n'
    connection = Mock()
    connection.sock.recv.side_effect = [raw, b'']
    monkeypatch.setattr(igd.http.client, 'HTTPConnection', Mock(return_value=connection))
    response = igd._read_http(GATEWAY, CONTROL, igd.time.monotonic() + 4, Event(), action)
    method, path, payload, headers = connection.request.call_args.args
    assert (method, path) == ('POST', '/soap')
    assert headers['SOAPAction'] == f'"{igd._SERVICE}#{action}"'
    assert b'GetTotalBytesSent' in payload
    assert igd._read_fields(response, action) == {'tx_bytes': 2**32 - 1}


def test_dripping_response_exhausts_request_wall_clock_budget(monkeypatch):
    clock = [10.0]

    def trickle(_):
        clock[0] += 0.5
        return b'x'

    connection = Mock()
    connection.sock.recv.side_effect = trickle
    monkeypatch.setattr(igd.http.client, 'HTTPConnection', Mock(return_value=connection))
    monkeypatch.setattr(igd.time, 'monotonic', lambda: clock[0])
    with pytest.raises(TimeoutError):
        igd._read_http(GATEWAY, DESCRIPTION, 20, Event())
    assert connection.sock.recv.call_count == 3
    connection.close.assert_called_once()


def test_partial_sample_preserves_readable_raw_zero_and_uses_description_once(monkeypatch):
    discover = Mock(return_value=DESCRIPTION)
    monkeypatch.setattr(igd, '_discover', discover)

    def request(gateway, url, _deadline, _stop, action=None):
        assert gateway == GATEWAY
        if action is None:
            assert url == DESCRIPTION
            return descriptor()
        assert url == CONTROL
        if action == 'GetCommonLinkProperties':
            return soap(action, NewPhysicalLinkStatus='Up', NewLayer1DownstreamMaxBitRate=1_000_000_000,
                        NewLayer1UpstreamMaxBitRate=100_000_000)
        if action == 'GetTotalBytesReceived':
            return soap(action, NewTotalBytesReceived=0)
        if action == 'GetTotalBytesSent':
            return soap(action, NewTotalBytesSent=2**32)
        raise AssertionError(action)

    read = Mock(side_effect=request)
    monkeypatch.setattr(igd, '_read_http', read)
    collector = igd.GatewayTelemetry(GATEWAY)
    assert collector.snapshot(GATEWAY, interval=60)['state'] == 'awaiting_sample'
    collector.poll(GATEWAY, Event())
    collector.poll(GATEWAY, Event())
    discover.assert_called_once()
    sample = collector.snapshot(GATEWAY, interval=60)
    assert sample['state'] == 'partial' and sample['physical_link'] == 'Up'
    assert (sample['rx_bytes'], sample['tx_bytes']) == (0, None)
    assert sample['max_downstream_bps'] == 1_000_000_000
    assert sample['checked_at'].endswith('Z')
    assert not any('mbps' in field for field in sample)
    assert collector.snapshot('192.168.1.2', interval=60)['rx_bytes'] is None


def test_unsupported_timeout_and_stale_are_distinct(monkeypatch):
    collector = igd.GatewayTelemetry(GATEWAY)
    monkeypatch.setattr(igd, '_discover', Mock(side_effect=TimeoutError))
    collector.poll(GATEWAY, Event())
    assert collector.snapshot(GATEWAY, interval=60)['state'] == 'unavailable'
    monkeypatch.setattr(igd, '_discover', Mock(return_value=DESCRIPTION))
    monkeypatch.setattr(igd, '_read_http', Mock(return_value=b'<root><device/></root>'))
    collector.poll(GATEWAY, Event())
    assert collector.snapshot(GATEWAY, interval=60)['state'] == 'unsupported'
    collector._sample = (datetime.now(timezone.utc) - timedelta(minutes=10), 'partial',
                         {**igd._FIELDS, 'rx_bytes': 250})
    assert collector.snapshot(GATEWAY, interval=60)['state'] == 'stale'


def test_analytics_uses_saved_gateway_observations_even_with_igd_disabled(app, client, db_session, monkeypatch):
    monkeypatch.setattr(app.bandwidth_monitor, 'gateway_telemetry', igd.GatewayTelemetry(''))
    now = datetime.utcnow()
    db_session.add_all([
        WanCheck(gateway_ip=GATEWAY, timestamp=now, gateway_up=True, gateway_rtt_ms=.5),
        WanCheck(gateway_ip=GATEWAY, timestamp=now - timedelta(minutes=2), gateway_up=False),
        WanCheck(gateway_ip='192.168.1.2', timestamp=now - timedelta(minutes=3), gateway_up=True, gateway_rtt_ms=10),
    ])
    db_session.commit()
    discover = Mock()
    monkeypatch.setattr(igd, '_discover', discover)
    response = client.get('/api/analytics/gateway-telemetry?hours=999')
    assert response.status_code == 200
    body = response.get_json()
    assert body['gateway'] == GATEWAY
    assert body['observed'] == {'state': 'reachable', 'checked_at': now.isoformat() + 'Z', 'rtt_ms': .5,
                               'avg_rtt_ms': .5, 'successful_checks': 1, 'checks': 2, 'hours': 168}
    assert body['telemetry']['state'] == 'disabled'
    assert body['telemetry']['rx_bytes'] is None
    discover.assert_not_called()
