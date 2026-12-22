"""TACACS+ client for ClearPass device-admin demos (RFC 8907).

Each stage opens its own TCP connection. That is the "multiple connections"
behaviour an Aruba switch uses: authentication, then shell authorization, then
an accounting record.
"""

import hashlib
import os
import socket
import struct

import capture

AUTHEN = 0x01
AUTHOR = 0x02
ACCT = 0x03

VER_AUTHEN = 0xC0
VER_MINOR1 = 0xC1

STATUS_PASS = 0x01
STATUS_FAIL = 0x02
STATUS_GETDATA = 0x03
STATUS_GETUSER = 0x04
STATUS_GETPASS = 0x05
STATUS_ERROR = 0x07

AUTHOR_PASS_ADD = 0x01
AUTHOR_PASS_REPL = 0x02
AUTHOR_FAIL = 0x10
AUTHOR_ERROR = 0x11

ACCT_SUCCESS = 0x01
ACCT_ERROR = 0x02
ACCT_START = 0x02
ACCT_STOP = 0x04
ACCT_WATCHDOG = 0x08

AUTHEN_METH_TACACS = 0x06
ACTION_LOGIN = 0x01
TYPE_ASCII = 0x01
TYPE_PAP = 0x02
SVC_LOGIN = 0x01

HEADER = 12


def _authen_version(pap: bool) -> int:
    """RFC 8907 minor version. ASCII is 0xC0. PAP is 0xC1.

    ClearPass does not answer a PAP start that is marked as ASCII.
    """
    return VER_MINOR1 if pap else VER_AUTHEN


def _tacacs_io(host: str, port: int, err: BaseException, connected: bool, timeout: float | None = None) -> RuntimeError:
    """Turn a socket error into a tape line that says how far the session got."""
    limit = f' in {int(round(timeout))}s' if timeout else ''
    if isinstance(err, socket.timeout):
        if connected:
            return RuntimeError(
                f'TACACS+ {host}:{port}: connected, but no TACACS+ reply arrived{limit}.'
            )
        return RuntimeError(
            f'TACACS+ {host}:{port}: TCP connection timed out{limit} before it was accepted.'
        )
    if isinstance(err, ConnectionRefusedError):
        return RuntimeError(f'TACACS+ {host}:{port}: connection refused.')
    return RuntimeError(f'TACACS+ {host}:{port}: {err}')


def obfuscate(session_id: int, key: bytes, version: int, seq: int, payload: bytes) -> bytes:
    """TACACS+ body pad. Applying it twice returns the original bytes."""
    if not key:
        return payload
    out = bytearray()
    previous = b''
    while len(out) < len(payload):
        digest = hashlib.md5()
        digest.update(struct.pack('!I', session_id))
        digest.update(key)
        digest.update(bytes((version, seq)))
        digest.update(previous)
        previous = digest.digest()
        out.extend(previous)
    return bytes(a ^ b for a, b in zip(payload, out[:len(payload)]))


def _header(version: int, kind: int, seq: int, session_id: int, body: bytes) -> bytes:
    return struct.pack('!BBBBII', version, kind, seq, 0, session_id, len(body))


def _pack(version: int, kind: int, seq: int, session_id: int, key: bytes, body: bytes) -> bytes:
    hidden = obfuscate(session_id, key, version, seq, body)
    return _header(version, kind, seq, session_id, hidden) + hidden


def _unpack(packet: bytes, key: bytes) -> tuple[dict, bytes]:
    if len(packet) < HEADER:
        raise RuntimeError('TACACS+ reply is shorter than a header.')
    version, kind, seq, flags, session_id, length = struct.unpack('!BBBBII', packet[:HEADER])
    if len(packet) < HEADER + length:
        raise RuntimeError('TACACS+ reply ended before the body.')
    body = packet[HEADER:HEADER + length]
    if not (flags & 0x01):
        body = obfuscate(session_id, key, version, seq, body)
    return {
        'version': version,
        'type': kind,
        'seq': seq,
        'session': session_id,
    }, body


class _Conn:
    def __init__(self, host: str, port: int, key: bytes, timeout: float):
        self.host = host
        self.port = port
        self.key = key
        self.timeout = timeout
        try:
            self.sock = socket.create_connection((host, port), timeout)
        except OSError as err:
            raise _tacacs_io(host, port, err, connected=False, timeout=timeout) from err
        self.sock.settimeout(timeout)
        self.buf = b''

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _remember(self, packet: bytes, outgoing: bool):
        try:
            local = self.sock.getsockname()
            peer = self.sock.getpeername()
        except OSError:
            return
        if outgoing:
            capture.note(local[0], local[1], peer[0], peer[1], packet, 'tcp')
        else:
            capture.note(peer[0], peer[1], local[0], local[1], packet, 'tcp')

    def send(self, packet: bytes):
        try:
            self.sock.sendall(packet)
        except OSError as err:
            raise _tacacs_io(self.host, self.port, err, connected=True, timeout=self.timeout) from err
        self._remember(packet, outgoing=True)

    def read(self) -> bytes:
        try:
            while len(self.buf) < HEADER:
                chunk = self.sock.recv(4096)
                if not chunk:
                    raise RuntimeError('TACACS+ server closed the connection.')
                self.buf += chunk
            length = struct.unpack('!I', self.buf[8:12])[0]
            if length > 65535:
                raise RuntimeError('TACACS+ reply claims an implausible length.')
            while len(self.buf) < HEADER + length:
                chunk = self.sock.recv(4096)
                if not chunk:
                    raise RuntimeError('TACACS+ server closed the connection mid-reply.')
                self.buf += chunk
        except OSError as err:
            raise _tacacs_io(self.host, self.port, err, connected=True, timeout=self.timeout) from err
        packet = self.buf[:HEADER + length]
        self.buf = self.buf[HEADER + length:]
        self._remember(packet, outgoing=False)
        return packet


def _authen_start(username: str, password: str, port: str, rem: str, priv: int, pap: bool) -> bytes:
    user = username.encode('utf-8')
    port_b = port.encode('utf-8')
    rem_b = rem.encode('utf-8')
    data = password.encode('utf-8') if pap else b''
    return struct.pack(
        '!BBBBBBBB',
        ACTION_LOGIN,
        priv & 0xFF,
        TYPE_PAP if pap else TYPE_ASCII,
        SVC_LOGIN,
        len(user),
        len(port_b),
        len(rem_b),
        len(data),
    ) + user + port_b + rem_b + data


def _authen_continue(message: str) -> bytes:
    raw = message.encode('utf-8')
    return struct.pack('!HHB', len(raw), 0, 0) + raw


def _parse_authen_reply(body: bytes) -> dict:
    if len(body) < 6:
        raise RuntimeError('Authentication reply is truncated.')
    status, flags, msg_len, data_len = struct.unpack('!BBHH', body[:6])
    msg = body[6:6 + msg_len].decode('utf-8', 'replace')
    return {'status': status, 'noEcho': bool(flags & 0x01), 'message': msg.strip()}


def _arg_body(method_byte: int, priv: int, authen_type: int, service: int, user: str, port: str, rem: str, args: list[str], lead: bytes) -> bytes:
    """Shared tail of an authorization or accounting body."""
    user_b = user.encode('utf-8')
    port_b = port.encode('utf-8')
    rem_b = rem.encode('utf-8')
    encoded = [a.encode('utf-8') for a in args]
    lengths = b''.join(bytes((len(a),)) for a in encoded)
    head = lead + struct.pack(
        '!BBBBBBBB',
        method_byte,
        priv & 0xFF,
        authen_type,
        service,
        len(user_b),
        len(port_b),
        len(rem_b),
        len(encoded),
    )
    return head + lengths + user_b + port_b + rem_b + b''.join(encoded)


def _author_request(priv: int, authen_type: int, user: str, port: str, rem: str, args: list[str]) -> bytes:
    return _arg_body(AUTHEN_METH_TACACS, priv, authen_type, SVC_LOGIN, user, port, rem, args, b'')


def _parse_author_reply(body: bytes) -> dict:
    if len(body) < 6:
        raise RuntimeError('Authorization reply is truncated.')
    status, arg_cnt, msg_len, data_len = struct.unpack('!BBHH', body[:6])
    cursor = 6 + arg_cnt
    arg_lens = list(body[6:cursor])
    msg = body[cursor:cursor + msg_len].decode('utf-8', 'replace')
    cursor += msg_len + data_len
    returned = []
    for length in arg_lens:
        returned.append(body[cursor:cursor + length].decode('utf-8', 'replace'))
        cursor += length
    return {'status': status, 'message': msg.strip(), 'args': returned}


def _acct_request(flags: int, priv: int, authen_type: int, user: str, port: str, rem: str, args: list[str]) -> bytes:
    return _arg_body(AUTHEN_METH_TACACS, priv, authen_type, SVC_LOGIN, user, port, rem, args, bytes((flags,)))


def _parse_acct_reply(body: bytes) -> dict:
    if len(body) < 5:
        raise RuntimeError('Accounting reply is truncated.')
    msg_len, data_len, status = struct.unpack('!HHB', body[:5])
    msg = body[5:5 + msg_len].decode('utf-8', 'replace')
    return {'status': status, 'message': msg.strip()}


def _status_name(table: dict, status: int) -> str:
    return table.get(status, f'0x{status:02x}')


def split_args(text: str) -> list[str]:
    rows = []
    for line in (text or '').splitlines():
        line = line.strip()
        if not line:
            continue
        if not any(mark in line for mark in ('=', '*')):
            raise ValueError(f'AV-pair "{line}" needs "=" or "*".')
        rows.append(line)
    return rows


def run(target: dict, cue: dict) -> list[dict]:
    host = target['host']
    port = int(target.get('tacacsPort') or 49)
    key = (target.get('tacacsKey') or '').encode('utf-8')
    if not key:
        raise RuntimeError('TACACS+ key is empty.')
    username = (cue.get('username') or '').strip()
    password = cue.get('password') if cue.get('password') is not None else ''
    if not username:
        raise RuntimeError('Username is empty.')
    priv = int(cue.get('privLvl') if cue.get('privLvl') is not None else 15)
    remote_port = cue.get('remotePort') or 'vty0'
    rem = cue.get('remAddr') or ''
    timeout = max(1.0, float(target.get('timeoutMs') or 8000) / 1000.0)
    pap = cue.get('authenMethod') == 'pap'
    authen_type = TYPE_PAP if pap else TYPE_ASCII
    events = []

    if cue.get('authenticate', True):
        events.append(_authenticate(
            host, port, key, timeout, username, password, remote_port, rem, priv, pap,
        ))
        if events[-1]['result'] != 'pass':
            return events

    if cue.get('authorize'):
        args = list(cue.get('authorArgs') or [])
        if not any(a.startswith('service=') or a.startswith('service*') for a in args):
            args = [f"service={cue.get('service') or 'shell'}"] + args
        events.append(_authorize(
            host, port, key, timeout, username, remote_port, rem, priv, authen_type, args,
        ))
        if events[-1]['result'] != 'pass':
            return events

    if cue.get('account'):
        args = list(cue.get('acctArgs') or [])
        if not any(a.startswith('service=') or a.startswith('service*') for a in args):
            args = [f"service={cue.get('service') or 'shell'}"] + args
        flag = {'start': ACCT_START, 'watchdog': ACCT_WATCHDOG}.get(cue.get('acctType'), ACCT_STOP)
        events.append(_account(
            host, port, key, timeout, username, remote_port, rem, priv, authen_type, flag, args,
        ))
    return events


def _roundtrip(host, port, key, timeout, version, kind, body) -> tuple[dict, bytes]:
    session_id = struct.unpack('!I', os.urandom(4))[0]
    packet = _pack(version, kind, 1, session_id, key, body)
    conn = _Conn(host, port, key, timeout)
    try:
        conn.send(packet)
        raw = conn.read()
    except OSError as err:
        raise RuntimeError(f'TACACS+ {host}:{port}: {err}') from err
    finally:
        conn.close()
    return _unpack(raw, key)


def _authenticate(host, port, key, timeout, username, password, remote_port, rem, priv, pap) -> dict:
    session_id = struct.unpack('!I', os.urandom(4))[0]
    seq = 1
    body = _authen_start(username, password, remote_port, rem, priv, pap)
    version = _authen_version(pap)
    conn = _Conn(host, port, key, timeout)
    try:
        conn.send(_pack(version, AUTHEN, seq, session_id, key, body))
        for _ in range(6):
            header, reply_body = _unpack(conn.read(), key)
            reply = _parse_authen_reply(reply_body)
            status = reply['status']
            if status == STATUS_PASS:
                detail = reply['message'] or 'accepted'
                return {'stage': 'authentication', 'result': 'pass', 'username': username, 'detail': detail}
            if status in (STATUS_FAIL, STATUS_ERROR):
                return {
                    'stage': 'authentication',
                    'result': 'fail',
                    'username': username,
                    'detail': reply['message'] or _status_name({}, status),
                }
            if status == STATUS_GETUSER:
                message = username
            elif status in (STATUS_GETPASS, STATUS_GETDATA):
                message = password
            else:
                return {
                    'stage': 'authentication',
                    'result': 'fail',
                    'username': username,
                    'detail': f"unexpected status 0x{status:02x}",
                }
            seq = header['seq'] + 1
            conn.send(_pack(version, AUTHEN, seq, session_id, key, _authen_continue(message)))
    except OSError as err:
        raise RuntimeError(f'TACACS+ {host}:{port}: {err}') from err
    finally:
        conn.close()
    return {'stage': 'authentication', 'result': 'fail', 'username': username, 'detail': 'too many prompts'}


def _authorize(host, port, key, timeout, username, remote_port, rem, priv, authen_type, args) -> dict:
    body = _author_request(priv, authen_type, username, remote_port, rem, args)
    _, reply_body = _roundtrip(host, port, key, timeout, VER_MINOR1, AUTHOR, body)
    reply = _parse_author_reply(reply_body)
    passed = reply['status'] in (AUTHOR_PASS_ADD, AUTHOR_PASS_REPL)
    extra = ', '.join(reply['args']) if reply['args'] else reply['message']
    names = {AUTHOR_PASS_ADD: 'pass-add', AUTHOR_PASS_REPL: 'pass-repl', AUTHOR_FAIL: 'fail', AUTHOR_ERROR: 'error'}
    detail = extra or names.get(reply['status'], 'no arguments returned')
    return {
        'stage': 'authorization',
        'result': 'pass' if passed else 'fail',
        'username': username,
        'detail': detail,
    }


def _account(host, port, key, timeout, username, remote_port, rem, priv, authen_type, flags, args) -> dict:
    body = _acct_request(flags, priv, authen_type, username, remote_port, rem, args)
    _, reply_body = _roundtrip(host, port, key, timeout, VER_MINOR1, ACCT, body)
    reply = _parse_acct_reply(reply_body)
    passed = reply['status'] == ACCT_SUCCESS
    return {
        'stage': 'accounting',
        'result': 'pass' if passed else 'fail',
        'username': username,
        'detail': reply['message'] or ('recorded' if passed else 'rejected'),
    }
