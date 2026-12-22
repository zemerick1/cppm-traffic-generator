"""RADIUS client for ClearPass demos.

Speaks PAP, CHAP, and accounting. PEAP is handed to eapol_test. The packet
source address is whatever address this process uses to reach ClearPass, which
is the network device ClearPass will accept. NAS-IP-Address is only an
attribute inside the request.
"""

import hashlib
import hmac
import json
import os
import socket
import struct
import time
from pathlib import Path

ACCESS_REQUEST = 1
ACCESS_ACCEPT = 2
ACCESS_REJECT = 3
ACCOUNTING_REQUEST = 4
ACCOUNTING_RESPONSE = 5
ACCESS_CHALLENGE = 11

ATTR_USER_NAME = 1
ATTR_USER_PASSWORD = 2
ATTR_CHAP_PASSWORD = 3
ATTR_NAS_IP = 4
ATTR_NAS_PORT = 5
ATTR_SERVICE_TYPE = 6
ATTR_FILTER_ID = 11
ATTR_FRAMED_MTU = 12
ATTR_REPLY_MESSAGE = 18
ATTR_CLASS = 25
ATTR_CALLED_STATION = 30
ATTR_CALLING_STATION = 31
ATTR_NAS_IDENTIFIER = 32
ATTR_ACCT_STATUS = 40
ATTR_ACCT_SESSION_ID = 44
ATTR_CHAP_CHALLENGE = 60
ATTR_NAS_PORT_TYPE = 61
ATTR_MESSAGE_AUTH = 80
ATTR_VENDOR = 26

ARUBA = 14823
ARUBA_USER_ROLE = 1
ARUBA_USER_VLAN = 2
ARUBA_ESSID = 5
ARUBA_PORT_ID = 7

# These are already produced by the request, or they are keying material.
# A typed extra attribute cannot stand in for them.
_BLOCKED_EXTRAS = {ATTR_USER_PASSWORD, ATTR_CHAP_PASSWORD, ATTR_CHAP_CHALLENGE, ATTR_MESSAGE_AUTH, 79}
# Password fields, the EAP tunnel, and Message-Authenticator are not policy results.
_QUIET_REPLY = {2, 3, 79, 80}
_QUIET_VSA = {(311, 16), (311, 17)}

_dictionary = None


def attribute_dictionary() -> dict:
    """Name lookup for the IETF, Aruba, HPE, Cisco, and Juniper dictionaries."""
    global _dictionary
    if _dictionary is None:
        path = Path(__file__).resolve().parent / 'static' / 'attributes.json'
        rows = json.loads(path.read_text(encoding='utf-8'))
        _dictionary = {row['name'].casefold(): row for row in rows}
    return _dictionary


def lookup_attribute(name: str) -> dict:
    spec = attribute_dictionary().get((name or '').strip().casefold())
    if spec is None:
        raise ValueError(f'Unknown RADIUS attribute "{name}".')
    return spec


def _encode_payload(spec: dict, text: str) -> bytes:
    kind = spec['type']
    raw = (text or '').strip()
    if kind == 'string':
        if not raw:
            raise ValueError(f'{spec["name"]} needs a value.')
        return raw.encode('utf-8')
    if kind == 'integer':
        try:
            number = int(raw, 10)
        except ValueError as err:
            raise ValueError(f'{spec["name"]} takes an integer.') from err
        if number < 0 or number > 0xFFFFFFFF:
            raise ValueError(f'{spec["name"]} is outside the 32-bit range.')
        return struct.pack('!I', number)
    if kind == 'ip':
        try:
            return socket.inet_aton(raw)
        except OSError as err:
            raise ValueError(f'{spec["name"]} takes an IPv4 address.') from err
    if kind == 'ipv6':
        try:
            return socket.inet_pton(socket.AF_INET6, raw)
        except OSError as err:
            raise ValueError(f'{spec["name"]} takes an IPv6 address.') from err
    hexes = ''.join(ch for ch in raw if ch in '0123456789abcdefABCDEF')
    if len(hexes) != len(raw.replace(' ', '')) or len(hexes) % 2:
        raise ValueError(f'{spec["name"]} takes an even number of hex digits.')
    if not hexes:
        raise ValueError(f'{spec["name"]} needs a value.')
    return bytes.fromhex(hexes)


def encode_named(name: str, text: str) -> bytes:
    """One RADIUS attribute, IETF or vendor-specific, from a dictionary name."""
    spec = lookup_attribute(name)
    if spec['vendor'] == 0 and spec['id'] in _BLOCKED_EXTRAS:
        raise ValueError(f'{spec["name"]} is set by the request itself.')
    payload = _encode_payload(spec, text)
    if spec['vendor']:
        body = struct.pack('!IBB', spec['vendor'], spec['id'], 2 + len(payload)) + payload
        return _attr(ATTR_VENDOR, body)
    return _attr(spec['id'], payload)


def extra_attributes(cue: dict) -> list:
    encoded = []
    for row in cue.get('extra') or []:
        if not isinstance(row, dict):
            continue
        name = (row.get('name') or '').strip()
        if not name:
            continue
        encoded.append(encode_named(name, row.get('value') or ''))
    return encoded


def eapol_arguments(cue: dict) -> list:
    """-N arguments for the same extras eapol_test will add to the Access-Request."""
    args = []
    for row in cue.get('extra') or []:
        if not isinstance(row, dict):
            continue
        name = (row.get('name') or '').strip()
        if not name:
            continue
        spec = lookup_attribute(name)
        if spec['vendor'] == 0 and spec['id'] in _BLOCKED_EXTRAS:
            raise ValueError(f'{spec["name"]} is set by the request itself.')
        payload = _encode_payload(spec, row.get('value') or '')
        if spec['vendor']:
            body = struct.pack('!IBB', spec['vendor'], spec['id'], 2 + len(payload)) + payload
            args += ['-N', f'26:x:{body.hex()}']
        elif spec['type'] == 'integer':
            args += ['-N', f"{spec['id']}:d:{int.from_bytes(payload, 'big')}"]
        elif spec['type'] == 'string':
            args += ['-N', f"{spec['id']}:s:{payload.decode('utf-8')}"]
        else:
            args += ['-N', f"{spec['id']}:x:{payload.hex()}"]
    return args


CODE_NAMES = {
    ACCESS_ACCEPT: 'accept',
    ACCESS_REJECT: 'reject',
    ACCESS_CHALLENGE: 'challenge',
    ACCOUNTING_RESPONSE: 'accounting',
}


def encrypt_password(secret: bytes, authenticator: bytes, password: str) -> bytes:
    """RFC 2865 User-Password hiding. Password is padded with NULs to 16."""
    raw = password.encode('utf-8')
    if len(raw) > 128:
        raise ValueError('Password is longer than 128 bytes.')
    if len(raw) % 16:
        raw += b'\x00' * (16 - (len(raw) % 16))
    if not raw:
        raw = b'\x00' * 16
    out = b''
    last = authenticator
    for offset in range(0, len(raw), 16):
        digest = hashlib.md5(secret + last).digest()
        block = raw[offset:offset + 16]
        mixed = bytes(a ^ b for a, b in zip(block, digest))
        out += mixed
        last = mixed
    return out


def decrypt_password(secret: bytes, authenticator: bytes, hidden: bytes) -> bytes:
    last = authenticator
    out = b''
    for offset in range(0, len(hidden), 16):
        digest = hashlib.md5(secret + last).digest()
        block = hidden[offset:offset + 16]
        out += bytes(a ^ b for a, b in zip(block, digest))
        last = block
    return out.rstrip(b'\x00')


def _attr(attr_type: int, value: bytes) -> bytes:
    if len(value) > 253:
        raise ValueError(f'Attribute {attr_type} is longer than 253 bytes.')
    return struct.pack('!BB', attr_type, 2 + len(value)) + value


def _string(attr_type: int, text: str) -> bytes:
    return _attr(attr_type, text.encode('utf-8'))


def _integer(attr_type: int, number: int) -> bytes:
    return _attr(attr_type, struct.pack('!I', int(number)))


def vendor_string(vendor: int, vendor_type: int, text: str) -> bytes:
    raw = text.encode('utf-8')
    body = struct.pack('!IBB', vendor, vendor_type, 2 + len(raw)) + raw
    return _attr(ATTR_VENDOR, body)


def sign_message_authenticator(packet: bytearray, secret: bytes) -> bytes:
    """Fill the zeroed Message-Authenticator and return the digest.

    The attribute has to already be present, with sixteen zero bytes, which is
    what the HMAC is computed over (RFC 2869).
    """
    offset = 20
    found = None
    while offset + 2 <= len(packet):
        attr_type = packet[offset]
        length = packet[offset + 1]
        if length < 2 or offset + length > len(packet):
            break
        if attr_type == ATTR_MESSAGE_AUTH:
            found = offset
            break
        offset += length
    if found is None:
        raise ValueError('Message-Authenticator is missing from the packet.')
    digest = hmac.new(secret, packet, hashlib.md5).digest()
    packet[found + 2:found + 18] = digest
    return digest


def parse_attributes(packet: bytes):
    offset = 20
    found = []
    while offset + 2 <= len(packet):
        attr_type = packet[offset]
        length = packet[offset + 1]
        if length < 2 or offset + length > len(packet):
            break
        found.append((attr_type, packet[offset + 2:offset + length]))
        offset += length
    return found


def _spec_by_id(vendor: int, attr_id: int):
    for spec in attribute_dictionary().values():
        if spec['vendor'] == vendor and spec['id'] == attr_id:
            return spec
    return None


def _show_payload(spec: dict, payload: bytes) -> str:
    kind = spec['type'] if spec else ''
    if kind == 'integer' and len(payload) == 4:
        return str(struct.unpack('!I', payload)[0])
    if kind == 'ip' and len(payload) == 4:
        return socket.inet_ntoa(payload)
    if kind == 'ipv6' and len(payload) == 16:
        return socket.inet_ntop(socket.AF_INET6, payload)
    if kind == 'string' or (not kind and payload and all(32 <= byte < 127 for byte in payload)):
        return payload.decode('utf-8', 'replace')
    return payload.hex()


def _remember(summary: dict, spec: dict | None, payload: bytes, fallback: str):
    text = _show_payload(spec, payload)
    name = spec['name'] if spec else fallback
    if name.endswith('User-Role'):
        summary['role'] = text
        summary['role_line'] = f'{name} {text}'
    elif name in ('Aruba-User-Vlan', 'Tunnel-Private-Group-Id'):
        summary['vlan'] = text
    elif name == 'Filter-Id':
        summary['filter_id'] = text
    elif name == 'Reply-Message':
        summary['reply'] = text
    summary['attributes'].append({'name': name, 'value': text})


def _vendor_lines(summary: dict, value: bytes):
    if len(value) < 6:
        return
    vendor = struct.unpack('!I', value[:4])[0]
    offset = 4
    while offset + 2 <= len(value):
        vtype = value[offset]
        vlen = value[offset + 1]
        if vlen < 2 or offset + vlen > len(value):
            break
        payload = value[offset + 2:offset + vlen]
        offset += vlen
        if (vendor, vtype) in _QUIET_VSA:
            continue
        spec = _spec_by_id(vendor, vtype)
        _remember(summary, spec, payload, f'Vendor-{vendor}-{vtype}')


def summarize_reply(packet: bytes) -> dict:
    code = packet[0]
    summary = {
        'code': code,
        'result': CODE_NAMES.get(code, f'code-{code}'),
        'reply': '',
        'role': '',
        'vlan': '',
        'filter_id': '',
        'class': b'',
        'role_line': '',
        'attributes': [],
    }
    for attr_type, value in parse_attributes(packet):
        if attr_type == ATTR_CLASS:
            summary['class'] = value
        if attr_type in _QUIET_REPLY:
            continue
        if attr_type == ATTR_VENDOR:
            _vendor_lines(summary, value)
            continue
        spec = _spec_by_id(0, attr_type)
        _remember(summary, spec, value, f'Attribute-{attr_type}')
    return summary


def format_mac(mac: str, style: str) -> str:
    hexes = ''.join(ch for ch in mac if ch in '0123456789abcdefABCDEF').upper()
    if len(hexes) != 12:
        return mac
    pairs = [hexes[i:i + 2] for i in range(0, 12, 2)]
    if style == 'aabbccddeeff':
        return hexes.lower()
    if style == 'AABBCCDDEEFF':
        return hexes
    if style == 'aa:bb:cc:dd:ee:ff':
        return ':'.join(pairs).lower()
    if style == 'AA:BB:CC:DD:EE:FF':
        return ':'.join(pairs)
    if style == 'aa-bb-cc-dd-ee-ff':
        return '-'.join(pairs).lower()
    return '-'.join(pairs)


def random_mac() -> str:
    raw = bytearray(os.urandom(6))
    raw[0] = (raw[0] & 0xFC) | 0x02
    return ':'.join(f'{b:02X}' for b in raw)


def _build_packet(code: int, identifier: int, authenticator: bytes, attributes: list) -> bytes:
    body = b''.join(attributes)
    header = struct.pack('!BBH', code, identifier, 20 + len(body))
    packet = bytearray(header + authenticator + body)
    return bytes(packet)


def build_access_request(secret: str, cue: dict, identity: dict) -> tuple[bytes, bytes]:
    """Return (packet, class-less request authenticator)."""
    secret_b = secret.encode('utf-8')
    authenticator = os.urandom(16)
    identifier = os.urandom(1)[0]
    username = identity['username']
    attributes = [_attr(ATTR_MESSAGE_AUTH, b'\x00' * 16), _string(ATTR_USER_NAME, username)]

    method = cue.get('method', 'mac')
    if method == 'chap':
        chap_id = os.urandom(1)[0]
        challenge = os.urandom(16)
        chap_hash = hashlib.md5(bytes([chap_id]) + identity['password'].encode('utf-8') + challenge).digest()
        attributes.append(_attr(ATTR_CHAP_PASSWORD, bytes([chap_id]) + chap_hash))
        attributes.append(_attr(ATTR_CHAP_CHALLENGE, challenge))
    else:
        attributes.append(_attr(ATTR_USER_PASSWORD, encrypt_password(secret_b, authenticator, identity['password'])))

    if cue.get('nasIp'):
        attributes.append(_attr(ATTR_NAS_IP, socket.inet_aton(cue['nasIp'])))
    attributes.append(_integer(ATTR_NAS_PORT, int(cue.get('nasPort') or 0)))
    attributes.append(_integer(ATTR_SERVICE_TYPE, int(cue.get('serviceType') or 1)))
    attributes.append(_integer(ATTR_FRAMED_MTU, int(cue.get('framedMtu') or 1200)))
    if identity.get('calling'):
        attributes.append(_string(ATTR_CALLING_STATION, identity['calling']))
    if identity.get('called'):
        attributes.append(_string(ATTR_CALLED_STATION, identity['called']))
    if cue.get('nasIdentifier'):
        attributes.append(_string(ATTR_NAS_IDENTIFIER, cue['nasIdentifier']))
    attributes.append(_integer(ATTR_NAS_PORT_TYPE, int(cue.get('nasPortType') or 19)))
    if cue.get('ssid'):
        attributes.append(vendor_string(ARUBA, ARUBA_ESSID, cue['ssid']))
    if identity.get('apMac'):
        attributes.append(vendor_string(ARUBA, ARUBA_PORT_ID, format_mac(identity['apMac'], 'AA:BB:CC:DD:EE:FF')))
    attributes.extend(extra_attributes(cue))

    packet = bytearray(_build_packet(ACCESS_REQUEST, identifier, authenticator, attributes))
    sign_message_authenticator(packet, secret_b)
    return bytes(packet), authenticator


def build_accounting(secret: str, cue: dict, identity: dict, session_id: str, class_attr: bytes) -> bytes:
    secret_b = secret.encode('utf-8')
    identifier = os.urandom(1)[0]
    attributes = [
        _attr(ATTR_MESSAGE_AUTH, b'\x00' * 16),
        _string(ATTR_USER_NAME, identity['username']),
        _integer(ATTR_ACCT_STATUS, 1),
        _string(ATTR_ACCT_SESSION_ID, session_id),
    ]
    if cue.get('nasIp'):
        attributes.append(_attr(ATTR_NAS_IP, socket.inet_aton(cue['nasIp'])))
    if identity.get('calling'):
        attributes.append(_string(ATTR_CALLING_STATION, identity['calling']))
    if cue.get('nasIdentifier'):
        attributes.append(_string(ATTR_NAS_IDENTIFIER, cue['nasIdentifier']))
    attributes.append(_integer(ATTR_NAS_PORT_TYPE, int(cue.get('nasPortType') or 19)))
    if class_attr:
        attributes.append(_attr(ATTR_CLASS, class_attr))
    # ClearPass follows FreeRADIUS rad_verify. For an Accounting-Request it
    # zeros the Request Authenticator before the HMAC, so the
    # Message-Authenticator covers a packet whose authenticator is still
    # sixteen zero bytes. The Request Authenticator is then MD5 over that
    # same packet with the Message-Authenticator filled in. Doing the MD5
    # first makes ClearPass drop the packet as an invalid
    # Message-Authenticator and send no Accounting-Response.
    packet = bytearray(_build_packet(ACCOUNTING_REQUEST, identifier, b'\x00' * 16, attributes))
    sign_message_authenticator(packet, secret_b)
    packet[4:20] = hashlib.md5(bytes(packet) + secret_b).digest()
    return bytes(packet)


def identity_for(cue: dict) -> dict:
    style = cue.get('macFormat') or 'AA-BB-CC-DD-EE-FF'
    ap = cue.get('apMac') or ''
    if cue.get('method') == 'mac':
        mac = random_mac() if cue.get('randomMac', True) else (cue.get('clientMac') or random_mac())
        shown = format_mac(mac, style)
        calling = shown
        password = shown
        username = shown
    else:
        username = (cue.get('username') or '').strip()
        password = cue.get('password') if cue.get('password') is not None else ''
        if cue.get('randomMac', False):
            calling = format_mac(random_mac(), style)
        else:
            calling = format_mac(cue.get('clientMac') or '', style) if cue.get('clientMac') else ''
    called = format_mac(ap, 'AABBCCDDEEFF') if ap else ''
    return {
        'username': username,
        'password': password,
        'calling': calling,
        'called': called,
        'apMac': ap,
    }


def _exchange(host: str, port: int, packet: bytes, timeout: float, attempts: int = 2) -> bytes:
    identifier = packet[1]
    last_error = 'No reply.'
    for _ in range(attempts):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(packet, (host, port))
            started = time.monotonic()
            while time.monotonic() - started < timeout:
                try:
                    data, _ = sock.recvfrom(4096)
                except socket.timeout:
                    last_error = f'No reply from {host}:{port}.'
                    break
                if len(data) >= 20 and data[1] == identifier:
                    return data
        except OSError as err:
            raise RuntimeError(f'Could not send to {host}:{port}: {err}') from err
        finally:
            sock.close()
    raise RuntimeError(last_error)


def describe(summary: dict, elapsed_ms: int) -> str:
    """The one-line tape summary. The full attribute list stays on the record."""
    bits = []
    if summary.get('role_line'):
        bits.append(summary['role_line'])
    elif summary.get('role'):
        bits.append(f"role {summary['role']}")
    if summary.get('vlan'):
        bits.append(f"vlan {summary['vlan']}")
    if summary.get('filter_id'):
        bits.append(summary['filter_id'])
    if summary.get('reply'):
        bits.append(summary['reply'])
    bits.append(f'{elapsed_ms} ms')
    return ' · '.join(bits)


def authenticate(target: dict, cue: dict) -> dict:
    host = target['host']
    port = int(target.get('radiusPort') or 1812)
    secret = target.get('radiusSecret') or ''
    if not secret:
        raise RuntimeError('RADIUS shared secret is empty.')
    who = identity_for(cue)
    if not who['username']:
        raise RuntimeError('Username is empty.')
    timeout = max(1.0, float(target.get('timeoutMs') or 8000) / 1000.0)
    started = time.monotonic()
    packet, _ = build_access_request(secret, cue, who)
    reply = _exchange(host, port, packet, timeout)
    elapsed = int((time.monotonic() - started) * 1000)
    summary = summarize_reply(reply)
    text = describe(summary, elapsed)
    outcome = {
        'result': summary['result'],
        'username': who['username'],
        'detail': text,
        'attributes': summary.get('attributes') or [],
        'elapsedMs': elapsed,
        'summary': summary,
        'identity': who,
    }
    if summary['result'] == 'accept':
        session = f'cue-{int(time.time())}-{os.urandom(3).hex()}'
        outcome['acctSessionId'] = session
    if cue.get('accounting') and summary['result'] == 'accept':
        try:
            acct = build_accounting(secret, cue, who, session, summary.get('class') or b'')
            acct_port = int(target.get('acctPort') or 1813)
            acct_reply = _exchange(host, acct_port, acct, timeout)
            acct_summary = summarize_reply(acct_reply)
            outcome['accounting'] = acct_summary['result']
            if acct_summary['result'] != 'accounting':
                outcome['detail'] += f" · accounting {acct_summary['result']}"
            else:
                outcome['detail'] += ' · accounting start'
        except Exception as err:
            outcome['detail'] += f' · accounting failed: {err}'
    return outcome
