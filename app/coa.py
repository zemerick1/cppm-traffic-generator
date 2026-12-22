"""Change of Authorization and Disconnect listener.

ClearPass sends these to the network device on UDP 3799. The packet is signed
the way FreeRADIUS signs an Accounting-Request: Message-Authenticator is
HMAC-MD5 over a header whose authenticator is still sixteen zero bytes, then
the Request Authenticator is MD5 over that packet plus the secret.

An ACK does not move a client. It tells ClearPass the device accepted the
change. The session is remembered after Access-Accept so the request can be
matched, and a Disconnect-ACK drops that memory.
"""

import hashlib
import hmac
import socket
import struct
import threading

from radius_client import parse_attributes, sign_message_authenticator, summarize_reply

DISCONNECT_REQUEST = 40
DISCONNECT_ACK = 41
DISCONNECT_NAK = 42
COA_REQUEST = 43
COA_ACK = 44
COA_NAK = 45

ATTR_MESSAGE_AUTH = 80
ATTR_PROXY_STATE = 33
ATTR_ERROR_CAUSE = 101

MISSING_ATTRIBUTE = 402
SESSION_NOT_FOUND = 503
MULTIPLE_SESSIONS = 508

_STRONG = ('acct_session_id', 'calling', 'username')
_IDENTIFIERS = {
    1: 'username',
    4: 'nas_ip',
    5: 'nas_port',
    25: 'class',
    30: 'called',
    31: 'calling',
    32: 'nas_identifier',
    44: 'acct_session_id',
}

_lock = threading.Lock()
_sessions = []
_sock = None
_thread = None
_generation = 0
_bound_port = 0
_armed = None
_on_event = None
_last_error = ''


def status() -> dict:
    with _lock:
        return {
            'listening': _sock is not None,
            'port': _bound_port,
            'sessions': len(_sessions),
        }


def clear():
    with _lock:
        _sessions.clear()


def remember(session: dict):
    if not isinstance(session, dict):
        return
    kept = {
        'label': session.get('label') or '',
        'username': session.get('username') or '',
        'calling': session.get('calling') or '',
        'called': session.get('called') or '',
        'nas_ip': session.get('nas_ip') or '',
        'nas_identifier': session.get('nas_identifier') or '',
        'nas_port': '' if session.get('nas_port') is None else str(session.get('nas_port')),
        'acct_session_id': session.get('acct_session_id') or '',
        'class': session.get('class') or '',
    }
    with _lock:
        _sessions.append(kept)
        del _sessions[:-200]


def _attr(attr_type: int, value: bytes) -> bytes:
    return struct.pack('!BB', attr_type, 2 + len(value)) + value


def _clip(datagram: bytes):
    if len(datagram) < 20:
        return None
    length = struct.unpack('!H', datagram[2:4])[0]
    if length < 20 or length > len(datagram):
        return None
    return bytearray(datagram[:length])


def _message_authenticator(packet: bytearray):
    offset = 20
    found = None
    while offset + 2 <= len(packet):
        attr_type = packet[offset]
        length = packet[offset + 1]
        if length < 2 or offset + length > len(packet):
            return None
        if attr_type == ATTR_MESSAGE_AUTH:
            if length != 18 or found is not None:
                return None
            found = offset
        offset += length
    return found


def _check_request(packet: bytearray, secret: bytes) -> str:
    """Return '' when the signature matches, otherwise a tape sentence."""
    ma_at = _message_authenticator(packet)
    if ma_at is None:
        return 'Message-Authenticator is missing.'
    saved_auth = bytes(packet[4:20])
    saved_ma = bytes(packet[ma_at + 2:ma_at + 18])
    packet[4:20] = b'\x00' * 16
    packet[ma_at + 2:ma_at + 18] = b'\x00' * 16
    digest = hmac.new(secret, packet, hashlib.md5).digest()
    packet[ma_at + 2:ma_at + 18] = saved_ma
    packet[4:20] = b'\x00' * 16
    expect = hashlib.md5(bytes(packet) + secret).digest()
    packet[4:20] = saved_auth
    if hmac.compare_digest(digest, saved_ma) and hmac.compare_digest(expect, saved_auth):
        return ''
    return 'The authenticator does not match the RADIUS secret.'


def build_response(code: int, identifier: int, request_auth: bytes, attributes: list, secret: bytes) -> bytes:
    """CoA-ACK/NAK or Disconnect-ACK/NAK, signed the way FreeRADIUS rad_sign does."""
    body = b''.join(attributes)
    packet = bytearray(struct.pack('!BBH', code, identifier & 0xFF, 20 + len(body)) + request_auth + body)
    sign_message_authenticator(packet, secret)
    packet[4:20] = hashlib.md5(bytes(packet) + secret).digest()
    return bytes(packet)


def build_request(code: int, secret: str, attributes: list, identifier: int = 1) -> bytes:
    """A CoA-Request or Disconnect-Request, for tests and for a manual send."""
    secret_b = secret.encode('utf-8')
    body = b''.join([_attr(ATTR_MESSAGE_AUTH, b'\x00' * 16), *attributes])
    packet = bytearray(struct.pack('!BBH', code, identifier & 0xFF, 20 + len(body)) + (b'\x00' * 16) + body)
    sign_message_authenticator(packet, secret_b)
    packet[4:20] = hashlib.md5(bytes(packet) + secret_b).digest()
    return bytes(packet)


def _text(attr_type: int, value: bytes) -> str:
    if attr_type == 4 and len(value) == 4:
        return socket.inet_ntoa(value)
    if attr_type == 5 and len(value) == 4:
        return str(struct.unpack('!I', value)[0])
    if attr_type == 25:
        return value.hex()
    return value.decode('utf-8', 'replace')


def _hex_mac(value: str):
    cleaned = ''.join(ch for ch in value if ch not in ':-. ')
    if len(cleaned) == 12 and all(ch in '0123456789abcdefABCDEF' for ch in cleaned):
        return cleaned.upper()
    return None


def _canon(key: str, value: str) -> str:
    text = '' if value is None else str(value).strip()
    if key in ('username', 'calling', 'called'):
        mac = _hex_mac(text)
        if mac:
            return mac
    if key == 'class':
        return text.lower()
    if key == 'acct_session_id':
        return text
    return text.casefold()


def _wanted(packet: bytes) -> dict:
    found = {}
    for attr_type, value in parse_attributes(packet):
        key = _IDENTIFIERS.get(attr_type)
        if key and key not in found:
            found[key] = _text(attr_type, value)
    return found


def _proxy_states(packet: bytes) -> list:
    return [value for attr_type, value in parse_attributes(packet) if attr_type == ATTR_PROXY_STATE]


def _match(wanted: dict):
    if not any(wanted.get(key) for key in _STRONG):
        return 'missing', None, 0
    hits = []
    for session in _sessions:
        strong = False
        agree = True
        for key, value in wanted.items():
            known = session.get(key) or ''
            if known == '':
                continue
            if _canon(key, known) != _canon(key, value):
                agree = False
                break
            if key in _STRONG:
                strong = True
        if agree and strong:
            hits.append(session)
    if len(hits) == 1:
        return 'ack', hits[0], 1
    if len(hits) > 1:
        return 'many', None, len(hits)
    return 'none', None, 0


def _detail(kind: str, outcome: str, session, count: int, attributes: list) -> str:
    if outcome == 'ack':
        label = (session or {}).get('label') or ''
        role = next((item['value'] for item in attributes if str(item.get('name') or '').endswith('User-Role')), '')
        bits = [f'{kind}-ACK']
        if label:
            bits.append(label)
        if role:
            bits.append(role)
        return ' · '.join(bits)
    if outcome == 'many':
        return f'{kind}-NAK · {count} sessions match. Include a calling station or session id.'
    if outcome == 'missing':
        return f'{kind}-NAK · need a username, calling station, or session id.'
    return f'{kind}-NAK · no matching session.'


def decide(datagram: bytes, secret: str):
    """Return (reply or None, tape event or None)."""
    packet = _clip(datagram)
    if packet is None or packet[0] not in (DISCONNECT_REQUEST, COA_REQUEST):
        return None, None
    kind = 'Disconnect' if packet[0] == DISCONNECT_REQUEST else 'CoA'
    problem = _check_request(packet, (secret or '').encode('utf-8'))
    if problem:
        return None, {
            'result': 'error',
            'label': kind,
            'username': '',
            'detail': f'{kind} dropped. {problem}',
            'attributes': [],
        }
    summary = summarize_reply(bytes(packet))
    attributes = summary.get('attributes') or []
    wanted = _wanted(packet)
    with _lock:
        outcome, session, count = _match(wanted)
        if outcome == 'ack' and packet[0] == DISCONNECT_REQUEST:
            try:
                _sessions.remove(session)
            except ValueError:
                pass
    ack = outcome == 'ack'
    reply_code = (DISCONNECT_ACK if packet[0] == DISCONNECT_REQUEST else COA_ACK) if ack else (
        DISCONNECT_NAK if packet[0] == DISCONNECT_REQUEST else COA_NAK
    )
    parts = [_attr(ATTR_MESSAGE_AUTH, b'\x00' * 16)]
    for value in _proxy_states(packet):
        parts.append(_attr(ATTR_PROXY_STATE, value))
    if not ack:
        cause = {'missing': MISSING_ATTRIBUTE, 'many': MULTIPLE_SESSIONS}.get(outcome, SESSION_NOT_FOUND)
        parts.append(_attr(ATTR_ERROR_CAUSE, struct.pack('!I', cause)))
    reply = build_response(reply_code, packet[1], bytes(packet[4:20]), parts, (secret or '').encode('utf-8'))
    username = ''
    if session:
        username = session.get('username') or ''
    elif wanted.get('username'):
        username = wanted['username']
    return reply, {
        'result': 'accept' if ack else 'reject',
        'label': kind,
        'username': username,
        'detail': _detail(kind, outcome, session, count, attributes),
        'attributes': attributes,
    }


def _serve(sock, generation: int, secret: str, on_event):
    while True:
        with _lock:
            if generation != _generation:
                return
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            return
        reply, event = decide(data, secret)
        if event and on_event:
            try:
                on_event(event)
            except Exception:
                pass
        if reply:
            try:
                sock.sendto(reply, addr)
            except OSError:
                pass


def _emit_error(text: str):
    global _last_error
    if text == _last_error:
        return
    _last_error = text
    if _on_event and text:
        try:
            _on_event({
                'result': 'error',
                'label': 'CoA',
                'username': '',
                'detail': text,
                'attributes': [],
            })
        except Exception:
            pass


def configure(secret: str, port: int, enabled: bool, on_event):
    """Listen while enabled and a RADIUS secret is known. Repeat calls with the same socket stay put."""
    global _sock, _thread, _generation, _bound_port, _armed, _on_event, _last_error
    secret = secret or ''
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = -1
    problem = ''
    with _lock:
        _on_event = on_event
        if not enabled or not secret:
            _close_locked()
            _armed = None
            _last_error = ''
            return
        if port != 0 and not (1 <= port <= 65535):
            _close_locked()
            _armed = None
            problem = 'CoA port has to be between 1 and 65535.'
        elif _armed == (secret, port, True) and _sock is not None and _thread is not None and _thread.is_alive():
            return
        else:
            _close_locked()
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(('0.0.0.0', port))
                sock.settimeout(0.5)
            except OSError as err:
                sock.close()
                problem = f'CoA listener could not bind UDP {port}: {err}'
            else:
                _sock = sock
                _bound_port = sock.getsockname()[1]
                _generation += 1
                generation = _generation
                _armed = (secret, port, True)
                _last_error = ''
                _thread = threading.Thread(
                    target=_serve,
                    args=(sock, generation, secret, on_event),
                    name='coa',
                    daemon=True,
                )
                _thread.start()
    if problem:
        _emit_error(problem)


def _close_locked():
    global _sock, _generation, _bound_port, _thread
    _generation += 1
    sock = _sock
    _sock = None
    _bound_port = 0
    _thread = None
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass
