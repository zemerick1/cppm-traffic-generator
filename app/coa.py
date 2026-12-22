"""Change of Authorization and Disconnect listener.

ClearPass sends these to the network device on UDP 3799. Aruba's dynamic
authorization templates do not include Message-Authenticator. The request is
still signed the way an Accounting-Request is: the Request Authenticator is
MD5 over the packet with that field zeroed, plus the secret. When a
Message-Authenticator is present it is checked too.

An ACK does not move a client. It tells ClearPass the device accepted the
change. The session is remembered after Access-Accept so the request can be
matched, and a Disconnect-ACK drops that memory.
"""

import hashlib
import hmac
import re
import socket
import struct
import threading

import capture
from radius_client import exchange_side, parse_attributes, sign_message_authenticator, summarize_reply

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

# Client keys, most specific first. NAS-IP-Address and NAS-Port ride along on
# the switch templates and are not part of the match.
_CLIENT_KEYS = ('acct_session_id', 'calling', 'username', 'framed_ip')
_IDENTIFIERS = {
    1: 'username',
    4: 'nas_ip',
    5: 'nas_port',
    8: 'framed_ip',
    25: 'class',
    30: 'called',
    31: 'calling',
    32: 'nas_identifier',
    44: 'acct_session_id',
}
# ClearPass prints this in Guest as the session id. It is ASCII inside Class.
_CPPM_SESSION = re.compile(rb'R[0-9A-Fa-f]{6,}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{6,}')

# Cisco and some controllers are told to use these instead of 3799. A packet
# that arrives on one of them is answered from that same socket, and the tape
# names the port, so a wrong device CoA port is visible.
_ALSO_WATCH = (1700, 5999)

_lock = threading.Lock()
_sessions = []
_socks = []
_threads = []
_generation = 0
_bound_port = 0
_bound_ports = []
_armed = None
_on_event = None
_last_error = ''


def status() -> dict:
    with _lock:
        alive = any(thread.is_alive() for thread in _threads)
        return {
            'listening': bool(_socks) and alive,
            'port': _bound_port,
            'ports': list(_bound_ports),
            'sessions': len(_sessions),
        }


def clear():
    with _lock:
        _sessions.clear()


def cppm_session_id(klass: bytes) -> str:
    """The Guest session id embedded in an Access-Accept Class attribute."""
    if not isinstance(klass, (bytes, bytearray)) or not klass:
        return ''
    found = _CPPM_SESSION.search(bytes(klass))
    return found.group(0).decode('ascii') if found else ''


def remember(session: dict):
    if not isinstance(session, dict):
        return
    klass = session.get('class') or ''
    cppm = session.get('cppm_session_id') or ''
    if not cppm and klass:
        try:
            cppm = cppm_session_id(bytes.fromhex(str(klass).strip()))
        except ValueError:
            cppm = ''
    kept = {
        'label': session.get('label') or '',
        'username': session.get('username') or '',
        'calling': session.get('calling') or '',
        'called': session.get('called') or '',
        'nas_ip': session.get('nas_ip') or '',
        'nas_identifier': session.get('nas_identifier') or '',
        'nas_port': '' if session.get('nas_port') is None else str(session.get('nas_port')),
        'acct_session_id': session.get('acct_session_id') or '',
        'cppm_session_id': cppm,
        'framed_ip': session.get('framed_ip') or '',
        'class': klass,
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
                return -1
            found = offset
        offset += length
    return found


def _check_request(packet: bytearray, secret: bytes) -> str:
    """Return '' when the signature matches, otherwise a tape sentence.

    Aruba templates omit Message-Authenticator. That request is legal: the
    Request Authenticator is MD5 over the packet with the field still zero.
    A Message-Authenticator that is present is HMAC-MD5. ClearPass computes
    that HMAC while the Request Authenticator is still zero. Some stacks hash
    the authenticator as received. Either one is accepted. A wrong secret
    fails both, and the packet is not answered.
    """
    ma_at = _message_authenticator(packet)
    saved_auth = bytes(packet[4:20])
    if ma_at is None:
        packet[4:20] = b'\x00' * 16
        expect = hashlib.md5(bytes(packet) + secret).digest()
        packet[4:20] = saved_auth
        if hmac.compare_digest(expect, saved_auth):
            return ''
        return 'The authenticator does not match the RADIUS secret.'
    if ma_at == -1:
        return 'Message-Authenticator is malformed.'
    saved_ma = bytes(packet[ma_at + 2:ma_at + 18])
    packet[ma_at + 2:ma_at + 18] = b'\x00' * 16
    as_received = hmac.new(secret, packet, hashlib.md5).digest()
    packet[4:20] = b'\x00' * 16
    zeroed = hmac.new(secret, packet, hashlib.md5).digest()
    packet[ma_at + 2:ma_at + 18] = saved_ma
    packet[4:20] = b'\x00' * 16
    expect = hashlib.md5(bytes(packet) + secret).digest()
    packet[4:20] = saved_auth
    ma_ok = hmac.compare_digest(as_received, saved_ma) or hmac.compare_digest(zeroed, saved_ma)
    if ma_ok and hmac.compare_digest(expect, saved_auth):
        return ''
    return 'The authenticator does not match the RADIUS secret.'


def build_response(code: int, identifier: int, request_auth: bytes, attributes: list, secret: bytes) -> bytes:
    """CoA-ACK/NAK or Disconnect-ACK/NAK, signed the way FreeRADIUS rad_sign does."""
    body = b''.join(attributes)
    packet = bytearray(struct.pack('!BBH', code, identifier & 0xFF, 20 + len(body)) + request_auth + body)
    sign_message_authenticator(packet, secret)
    packet[4:20] = hashlib.md5(bytes(packet) + secret).digest()
    return bytes(packet)


def build_request(code: int, secret: str, attributes: list, identifier: int = 1, message_authenticator: bool = True) -> bytes:
    """A CoA-Request or Disconnect-Request, for tests and for a manual send.

    message_authenticator is off for the Aruba templates, which do not send one.
    """
    secret_b = secret.encode('utf-8')
    parts = []
    if message_authenticator:
        parts.append(_attr(ATTR_MESSAGE_AUTH, b'\x00' * 16))
    parts.extend(attributes)
    body = b''.join(parts)
    packet = bytearray(struct.pack('!BBH', code, identifier & 0xFF, 20 + len(body)) + (b'\x00' * 16) + body)
    if message_authenticator:
        sign_message_authenticator(packet, secret_b)
    packet[4:20] = hashlib.md5(bytes(packet) + secret_b).digest()
    return bytes(packet)


def _text(attr_type: int, value: bytes) -> str:
    if attr_type in (4, 8, 9, 14) and len(value) == 4:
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
        return text.casefold()
    return text.casefold()


def _user_key(value: str) -> str:
    """Username the way a CoA names it: drop a realm and compare case-insensitively."""
    text = '' if value is None else str(value).strip()
    slash = text.rfind('\\')
    if slash != -1:
        text = text[slash + 1:]
    at = text.find('@')
    if at > 0:
        text = text[:at]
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


def _session_ids(session: dict) -> list:
    found = []
    for key in ('acct_session_id', 'cppm_session_id'):
        text = str(session.get(key) or '').strip()
        if text:
            found.append(text.casefold())
    return found


def _username_hits(session: dict, value: str) -> bool:
    mac = _hex_mac(str(value).strip())
    calling = session.get('calling') or ''
    if mac and calling and mac == _hex_mac(calling):
        return True
    known = session.get('username') or ''
    return bool(known) and _user_key(known) == _user_key(value)


def _hits(key: str, value: str) -> list:
    hits = []
    for session in _sessions:
        if key == 'acct_session_id':
            want = str(value).strip().casefold()
            if want and want in _session_ids(session):
                hits.append(session)
        elif key == 'calling':
            known = session.get('calling') or ''
            if known and _canon('calling', known) == _canon('calling', value):
                hits.append(session)
        elif key == 'username':
            if _username_hits(session, value):
                hits.append(session)
        elif key == 'framed_ip':
            known = session.get('framed_ip') or ''
            if known and _canon('framed_ip', known) == _canon('framed_ip', value):
                hits.append(session)
    return hits


def _match(wanted: dict):
    """One agreeing client key is enough.

    Wireless Disconnect and role change send only Calling-Station-Id. The VPN
    role change sends only Framed-IP-Address. Switch templates add User-Name,
    NAS-IP-Address, and NAS-Port. An Acct-Session-Id this process did not mint
    is ignored, because Guest's own id is not the one on the accounting start.
    Several sessions on the same key is a NAK, and a less specific key is not
    consulted after that.
    """
    if not any(str(wanted.get(key) or '').strip() for key in _CLIENT_KEYS):
        return 'missing', None, 0
    for key in _CLIENT_KEYS:
        value = str(wanted.get(key) or '').strip()
        if not value:
            continue
        hits = _hits(key, value)
        if key == 'acct_session_id' and not hits:
            continue
        if len(hits) == 1:
            return 'ack', hits[0], 1
        if len(hits) > 1:
            return 'many', None, len(hits)
    return 'none', None, 0


def _arrived(wanted: dict) -> str:
    labels = (
        ('calling', 'Calling-Station-Id'),
        ('username', 'User-Name'),
        ('framed_ip', 'Framed-IP-Address'),
        ('acct_session_id', 'Acct-Session-Id'),
        ('nas_ip', 'NAS-IP-Address'),
        ('nas_port', 'NAS-Port'),
    )
    return ', '.join(f'{label} {wanted[key]}' for key, label in labels if str(wanted.get(key) or '').strip())


def _detail(kind: str, outcome: str, session, count: int, attributes: list, wanted: dict) -> str:
    if outcome == 'ack':
        label = (session or {}).get('label') or ''
        role = next((item['value'] for item in attributes if str(item.get('name') or '').endswith('User-Role')), '')
        filt = next((item['value'] for item in attributes if item.get('name') == 'Filter-Id'), '')
        bits = [f'{kind}-ACK']
        if label:
            bits.append(label)
        if role:
            bits.append(role)
        elif filt:
            bits.append(filt)
        return ' · '.join(bits)
    if outcome == 'many':
        return f'{kind}-NAK · {count} sessions match. Include a calling station or session id.'
    if outcome == 'missing':
        return f'{kind}-NAK · need a calling station, username, framed IP, or session id.'
    arrived = _arrived(wanted)
    text = f'{kind}-NAK · no matching session.'
    if arrived:
        text += f' ClearPass sent {arrived}.'
    return text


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
            'received': [exchange_side(bytes(packet), f'{kind}-Request')],
            'sent': [],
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
        'detail': _detail(kind, outcome, session, count, attributes, wanted),
        'attributes': attributes,
        'received': [exchange_side(bytes(packet), f'{kind}-Request')],
        'sent': [exchange_side(reply, f'{kind}-ACK' if ack else f'{kind}-NAK')],
    }


def _serve(sock, generation: int, secret: str, on_event, bound_port: int):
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
        try:
            local = sock.getsockname()
        except OSError:
            local = ('0.0.0.0', bound_port)
        # The listener is bound to 0.0.0.0, so getsockname is not the address
        # ClearPass sent the packet to.
        src_ip, src_port = capture.endpoint(local[0], local[1], addr[0])
        capture.note(addr[0], addr[1], src_ip, src_port, data)
        reply, event = decide(data, secret)
        if event is not None:
            event = dict(event)
            event['detail'] = f'UDP {bound_port} · {event.get("detail") or ""}'.rstrip()
        if event and on_event:
            try:
                on_event(event)
            except Exception:
                pass
        if reply:
            try:
                # Source port has to be the port the request came in on.
                # A reply from a new socket is a different flow and ClearPass
                # ignores it.
                sock.sendto(reply, addr)
            except OSError:
                pass
            else:
                capture.note(src_ip, src_port, addr[0], addr[1], reply)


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


def _watch_ports(port: int) -> list:
    """The configured port, plus 1700 and 5999 when this is a real listener.

    Port 0 is an ephemeral bind used by tests. It must not also take the
    well-known CoA ports.
    """
    if port == 0:
        return [0]
    ports = [port]
    for extra in _ALSO_WATCH:
        if extra not in ports:
            ports.append(extra)
    return ports


def _bind(port: int):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('0.0.0.0', port))
        sock.settimeout(0.5)
    except OSError:
        sock.close()
        raise
    return sock


def configure(secret: str, port: int, enabled: bool, on_event):
    """Listen while enabled and a RADIUS secret is known. Repeat calls with the same socket stay put."""
    global _generation, _bound_port, _bound_ports, _armed, _on_event, _last_error
    secret = secret or ''
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = -1
    problem = ''
    extras = []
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
        elif (
            _armed == (secret, port, True)
            and _socks
            and _threads
            and any(thread.is_alive() for thread in _threads)
        ):
            return
        else:
            _close_locked()
            try:
                primary = _bind(port)
            except OSError as err:
                problem = f'CoA listener could not bind UDP {port}: {err}'
            else:
                bound = [primary]
                primary_port = primary.getsockname()[1]
                failed = []
                for extra in _watch_ports(port)[1:]:
                    try:
                        bound.append(_bind(extra))
                    except OSError as err:
                        failed.append(f'UDP {extra}: {err}')
                _socks[:] = bound
                _bound_port = primary_port
                _bound_ports = [sock.getsockname()[1] for sock in bound]
                _generation += 1
                generation = _generation
                _armed = (secret, port, True)
                _last_error = ''
                for sock in bound:
                    thread = threading.Thread(
                        target=_serve,
                        args=(sock, generation, secret, on_event, sock.getsockname()[1]),
                        name=f'coa-{sock.getsockname()[1]}',
                        daemon=True,
                    )
                    _threads.append(thread)
                    thread.start()
                extras = failed
    if problem:
        _emit_error(problem)
    elif extras:
        _emit_error('CoA listener could not bind ' + '; '.join(extras))


def _close_locked():
    global _generation, _bound_port, _bound_ports
    _generation += 1
    socks = list(_socks)
    _socks.clear()
    _threads.clear()
    _bound_port = 0
    _bound_ports = []
    for sock in socks:
        try:
            sock.close()
        except OSError:
            pass
