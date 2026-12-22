"""EAP methods by way of eapol_test.

The demo image builds eapol_test from wpa_supplicant. It speaks PEAP,
EAP-TLS, and TEAP, which is the part that is not worth reimplementing.
"""

import os
import re
import select
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time

import capture
from radius_client import (
    ARUBA, ARUBA_ESSID, ARUBA_PORT_ID, _attr, attribute_dictionary, describe,
    eapol_arguments, exchange_side, finish_accounting, format_mac, identity_for,
    summarize_reply, wire_nas_ip,
)

BINARY = os.environ.get('EAPOL_TEST') or shutil.which('eapol_test') or '/usr/local/bin/eapol_test'


def _q(value: str) -> str:
    return str(value).replace('\\', '\\\\').replace('"', '\\"')


def _vsa_hex(vendor_type: int, text: str) -> str:
    raw = text.encode('utf-8')
    blob = struct.pack('!IBB', ARUBA, vendor_type, 2 + len(raw)) + raw
    return blob.hex()


def method_label(cue: dict) -> str:
    method = cue.get('method') or 'peap'
    if method == 'tls':
        return 'EAP-TLS'
    if method == 'teap':
        return {
            'mschapv2': 'TEAP-MSCHAPv2',
            'tls': 'TEAP-TLS',
            'machine-tls-user-mschap': 'TEAP machine TLS + user MSCHAPv2',
            'machine-tls-user-tls': 'TEAP machine TLS + user TLS',
        }.get(cue.get('inner') or 'mschapv2', 'TEAP')
    return 'PEAP-MSCHAPv2'


def _needs_user_cert(cue: dict) -> bool:
    if cue.get('method') == 'tls':
        return True
    if cue.get('method') != 'teap':
        return False
    return (cue.get('inner') or 'mschapv2') in ('tls', 'machine-tls-user-tls')


def _needs_machine_cert(cue: dict) -> bool:
    return cue.get('method') == 'teap' and (cue.get('inner') or '') in (
        'machine-tls-user-mschap', 'machine-tls-user-tls',
    )


def _arguments(target: dict, cue: dict, who: dict, conf_path: str, auth_host: str = '', auth_port: int = 0) -> list[str]:
    mac = who['calling'] or '02:00:00:00:00:01'
    colon = format_mac(mac, 'aa:bb:cc:dd:ee:ff')
    timeout = max(5, int((float(target.get('timeoutMs') or 8000) / 1000) + 10))
    host = auth_host or target['host']
    port = auth_port or int(target.get('radiusPort') or 1812)
    cmd = [
        BINARY, '-c', conf_path, '-a', host,
        '-p', str(port),
        '-s', target.get('radiusSecret') or '',
        '-t', str(timeout),
        '-M', colon,
        '-N', f"61:d:{int(cue.get('nasPortType') or 19)}",
        '-N', f"6:d:{int(cue.get('serviceType') or 1)}",
        '-N', f"12:d:{int(cue.get('framedMtu') or 1200)}",
        # AOS-CX bounce fills these from the access request. Accounting already
        # sends them. Without them on the request, Change Status cannot build
        # the CoA and reports that the action could not be completed.
        '-N', f"5:d:{int(cue.get('nasPort') or 0)}",
        '-N', f"55:d:{int(time.time())}",
    ]
    if cue.get('nasIdentifier'):
        cmd += ['-N', f"32:s:{cue['nasIdentifier']}"]
    if who.get('called'):
        cmd += ['-N', f"30:s:{who['called']}"]
    nas_ip = wire_nas_ip(target, cue)
    if nas_ip:
        cmd += ['-N', '4:x:' + socket.inet_aton(nas_ip).hex()]
    if cue.get('ssid'):
        cmd += ['-N', '26:x:' + _vsa_hex(ARUBA_ESSID, cue['ssid'])]
    if who.get('apMac'):
        pretty = format_mac(who['apMac'], 'AA:BB:CC:DD:EE:FF')
        cmd += ['-N', '26:x:' + _vsa_hex(ARUBA_PORT_ID, pretty)]
    cmd += eapol_arguments(cue)
    return cmd


def _fragment(cue: dict, lines: list[str]):
    fragment = str(cue.get('fragmentSize') or '').strip()
    if not fragment:
        return
    try:
        size = int(fragment, 10)
    except ValueError as err:
        raise ValueError('EAP fragment size takes an integer.') from err
    if size < 200 or size > 1400:
        raise ValueError('EAP fragment size has to be between 200 and 1400.')
    lines.append(f'  fragment_size={size}')


def _config(who: dict, cue: dict, paths: dict) -> str:
    """wpa_supplicant network block.

    TEAP machine credentials use the machine_ prefix. ClearPass selects user
    or machine with the Identity-Type TLV, and eapol_test answers with the
    matching block. The outer TEAP identity stays anonymous.
    """
    method = cue.get('method') or 'peap'
    lines = [
        'network={',
        f'  ssid="{_q(cue.get("ssid") or "Demo-Net")}"',
        '  key_mgmt=WPA-EAP',
    ]
    if method == 'tls':
        lines += [
            '  eap=TLS',
            f'  identity="{_q(who["username"])}"',
            '  phase1="tls_disable_time_checks=1"',
            f'  client_cert="{paths["user_cert"]}"',
            f'  private_key="{paths["user_key"]}"',
        ]
    elif method == 'teap':
        inner = cue.get('inner') or 'mschapv2'
        if inner not in ('mschapv2', 'tls', 'machine-tls-user-mschap', 'machine-tls-user-tls'):
            raise ValueError('Unknown TEAP inner method.')
        lines += [
            '  eap=TEAP',
            '  anonymous_identity="anonymous"',
            f'  identity="{_q(who["username"])}"',
            '  phase1="teap_provisioning=0 tls_disable_time_checks=1"',
        ]
        if inner in ('mschapv2', 'machine-tls-user-mschap'):
            lines.append(f'  password="{_q(who["password"])}"')
            lines.append('  phase2="auth=MSCHAPV2"')
        else:
            lines.append('  phase2="auth=TLS"')
            lines.append(f'  client_cert2="{paths["user_cert"]}"')
            lines.append(f'  private_key2="{paths["user_key"]}"')
        if inner in ('machine-tls-user-mschap', 'machine-tls-user-tls'):
            lines.append(f'  machine_identity="{_q((cue.get("machineName") or "").strip())}"')
            lines.append('  machine_phase2="auth=TLS"')
            lines.append(f'  machine_client_cert="{paths["machine_cert"]}"')
            lines.append(f'  machine_private_key="{paths["machine_key"]}"')
    else:
        lines += [
            '  eap=PEAP',
            f'  identity="{_q(who["username"])}"',
            f'  password="{_q(who["password"])}"',
            '  phase1="peaplabel=0 tls_disable_time_checks=1"',
            '  phase2="auth=MSCHAPV2"',
        ]
    _fragment(cue, lines)
    if paths.get('ca'):
        lines.append(f'  ca_cert="{paths["ca"]}"')
        if method == 'teap' and _needs_user_cert(cue):
            lines.append(f'  ca_cert2="{paths["ca"]}"')
        if _needs_machine_cert(cue):
            lines.append(f'  machine_ca_cert="{paths["ca"]}"')
    lines.append('}')
    return '\n'.join(lines) + '\n'


def _unescape(text: str) -> str:
    out = []
    index = 0
    while index < len(text):
        if text[index] == '\\' and index + 1 < len(text):
            mark = text[index + 1]
            if mark == 'x' and index + 3 < len(text):
                out.append(chr(int(text[index + 2:index + 4], 16)))
                index += 4
                continue
            out.append({'n': '\n', 'r': '\r', 't': '\t', '\\': '\\', "'": "'"}.get(mark, mark))
            index += 2
            continue
        out.append(text[index])
        index += 1
    return ''.join(out)


def _message_blocks(output: str):
    """Split eapol_test's RADIUS dumps. PEAP prints every request and challenge."""
    blocks = []
    code = None
    lines = []
    for line in output.splitlines():
        header = re.search(r'RADIUS message: code=(\d+)', line)
        if header:
            if code is not None:
                blocks.append((code, lines))
            code = int(header.group(1))
            lines = []
            continue
        if code is not None:
            lines.append(line)
    if code is not None:
        blocks.append((code, lines))
    return blocks


def _attrs_from_block(lines: list[str]) -> list:
    attrs = []
    current = None
    for line in lines:
        found = re.search(r'Attribute\s+(\d+)\s+\(', line)
        if found:
            current = int(found.group(1))
            continue
        if current is None or 'Value:' not in line:
            continue
        raw = line.split('Value:', 1)[1].strip()
        spec = _ietf(current)
        kind = spec['type'] if spec else ''
        try:
            if raw.startswith("'") and raw.endswith("'") and len(raw) >= 2:
                payload = _unescape(raw[1:-1]).encode('utf-8')
            elif kind == 'integer':
                payload = struct.pack('!I', int(raw, 10))
            elif kind == 'ip':
                payload = socket.inet_aton(raw)
            else:
                payload = bytes.fromhex(''.join(raw.split()))
        except (ValueError, OSError):
            current = None
            continue
        attrs.append(_attr(current, payload))
        current = None
    return attrs


def _packet_from_lines(code: int, lines: list[str]) -> bytes:
    attrs = _attrs_from_block(lines)
    if not attrs:
        return b''
    body = b''.join(attrs)
    return struct.pack('!BBH', code, 0, 20 + len(body)) + (b'\x00' * 16) + body


def exchange_view(output: str) -> tuple[list, list]:
    """The access request we sent, and the accept ClearPass sent back.

    eapol_test prints every round of the tunnel. The first request carries
    the NAS attributes. Later requests are EAP fragments. The result is the
    last Access-Accept.
    """
    blocks = _message_blocks(output)
    sent = []
    received = []
    requests = [lines for code, lines in blocks if code == 1]
    accepts = [lines for code, lines in blocks if code == 2]
    if requests:
        packet = _packet_from_lines(1, requests[0])
        if packet:
            sent.append(exchange_side(packet, 'Access-Request'))
    if accepts:
        packet = _packet_from_lines(2, accepts[-1])
        if packet:
            received.append(exchange_side(packet, 'Access-Accept'))
    return sent, received


def summarize_eapol(output: str) -> dict:
    """Decode the Access-Accept only.

    eapol_test also dumps every Access-Request in the PEAP handshake. Those
    carry NAS-IP-Address, Calling-Station-Id, and the SSID, and they are not
    the result. Enforcement profile names and posture stay in Access Tracker.
    """
    accepts = [lines for code, lines in _message_blocks(output) if code == 2]
    attrs = _attrs_from_block(accepts[-1]) if accepts else []
    if not attrs:
        return {'result': 'accept', 'attributes': []}
    body = b''.join(attrs)
    packet = struct.pack('!BBH', 2, 0, 20 + len(body)) + (b'\x00' * 16) + body
    summary = summarize_reply(packet)
    summary['result'] = 'accept'
    return summary


def _ietf(attr_id: int):
    for spec in attribute_dictionary().values():
        if spec['vendor'] == 0 and spec['id'] == attr_id:
            return spec
    return None


def _material(directory: str, name: str, text: str) -> str:
    path = os.path.join(directory, name)
    body = (text or '').strip()
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(body)
        if not body.endswith('\n'):
            handle.write('\n')
    return path


class _RadiusRelay:
    """Carry eapol_test's RADIUS to ClearPass and remember each datagram.

    eapol_test opens its own socket, so those Access-Requests never reached
    the capture. The RADIUS bytes are forwarded as-is. The packet ClearPass
    receives still comes from this host.
    """

    def __init__(self, host: str, port: int):
        self.local = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.peer = None
        self.stop = threading.Event()
        self.thread = None
        try:
            self.local.bind(('127.0.0.1', 0))
            self.up.connect((host, int(port)))
        except OSError as err:
            self.local.close()
            self.up.close()
            raise RuntimeError(f'Could not relay RADIUS to {host}:{port}: {err}') from err
        self.port = self.local.getsockname()[1]
        remote = self.up.getpeername()
        local = self.up.getsockname()
        self.dst_ip = remote[0]
        self.dst_port = remote[1]
        self.src_ip, self.src_port = capture.endpoint(local[0], local[1], remote[0])
        self.thread = threading.Thread(target=self._run, name='radius-relay', daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join(2)
        for sock in (self.local, self.up):
            try:
                sock.close()
            except OSError:
                pass

    def _run(self):
        while not self.stop.is_set():
            try:
                ready, _, _ = select.select([self.local, self.up], [], [], 0.3)
            except OSError:
                return
            if self.local in ready:
                try:
                    data, addr = self.local.recvfrom(65535)
                    self.peer = addr
                    self.up.send(data)
                except OSError:
                    data = b''
                if data:
                    capture.note(self.src_ip, self.src_port, self.dst_ip, self.dst_port, data)
            if self.up in ready:
                try:
                    reply = self.up.recv(65535)
                except OSError:
                    reply = b''
                if reply:
                    capture.note(self.dst_ip, self.dst_port, self.src_ip, self.src_port, reply)
                    if self.peer:
                        try:
                            self.local.sendto(reply, self.peer)
                        except OSError:
                            pass


def authenticate(target: dict, cue: dict) -> dict:
    label = method_label(cue)
    if not os.path.isfile(BINARY) or not os.access(BINARY, os.X_OK):
        raise RuntimeError(f'eapol_test is not in this container, so {label} cannot run.')
    if not target.get('radiusSecret'):
        raise RuntimeError('RADIUS shared secret is empty.')
    who = identity_for(cue)
    if not who['username']:
        raise RuntimeError('Username is empty.')
    if _needs_user_cert(cue) and not ((cue.get('userCert') or '').strip() and (cue.get('userKey') or '').strip()):
        raise RuntimeError('User certificate is missing. Issue one, or paste a certificate and key.')
    if _needs_machine_cert(cue):
        if not (cue.get('machineName') or '').strip():
            raise RuntimeError('Machine name is empty.')
        if not ((cue.get('machineCert') or '').strip() and (cue.get('machineKey') or '').strip()):
            raise RuntimeError('Machine certificate is missing. Issue one, or paste a certificate and key.')
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix='cue-eap-') as directory:
        paths = {}
        ca_pem = (target.get('caPem') or '').strip()
        if ca_pem:
            paths['ca'] = _material(directory, 'ca.pem', ca_pem)
        if _needs_user_cert(cue):
            paths['user_cert'] = _material(directory, 'user.pem', cue.get('userCert') or '')
            paths['user_key'] = _material(directory, 'user.key', cue.get('userKey') or '')
        if _needs_machine_cert(cue):
            paths['machine_cert'] = _material(directory, 'machine.pem', cue.get('machineCert') or '')
            paths['machine_key'] = _material(directory, 'machine.key', cue.get('machineKey') or '')
        conf_path = os.path.join(directory, 'eap.conf')
        with open(conf_path, 'w', encoding='utf-8') as handle:
            handle.write(_config(who, cue, paths))
        relay = _RadiusRelay(target['host'], int(target.get('radiusPort') or 1812))
        try:
            proc = subprocess.run(
                _arguments(target, cue, who, conf_path, '127.0.0.1', relay.port),
                capture_output=True,
                text=True,
                timeout=max(20, int((float(target.get('timeoutMs') or 8000) / 1000) + 20)),
                check=False,
            )
        finally:
            relay.close()
    elapsed = int((time.monotonic() - started) * 1000)
    output = (proc.stdout or '') + '\n' + (proc.stderr or '')
    success = '\nSUCCESS\n' in f'\n{output}\n' or output.strip().endswith('SUCCESS')
    if success:
        summary = summarize_eapol(output)
        detail = describe(summary, elapsed) if summary.get('attributes') else f'{label} · {elapsed} ms'
        sent, received = exchange_view(output)
        return finish_accounting(target, cue, {
            'result': 'accept',
            'username': who['username'],
            'detail': detail,
            'attributes': summary.get('attributes') or [],
            'sent': sent,
            'received': received,
            'elapsedMs': elapsed,
            'summary': summary,
            'identity': who,
        })
    tail = [line.strip() for line in output.splitlines() if line.strip()]
    reason = tail[-1] if tail else f'eapol_test exited {proc.returncode}'
    return {
        'result': 'reject',
        'username': who['username'],
        'detail': f'{reason} · {elapsed} ms',
        'elapsedMs': elapsed,
        'summary': {'result': 'reject'},
        'identity': who,
    }
