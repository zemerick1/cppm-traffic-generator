"""A pcap of the datagrams this process already sent and received.

Each buffer is wrapped as IPv4/UDP or IPv4/TCP and written as classic pcap
with link type 101 (raw IP, no Ethernet header). Wireshark opens that file.
This is not an OS capture. eapol_test does not hand back its UDP datagrams,
so PEAP, EAP-TLS, and TEAP access packets are absent. Accounting this
process sends after an accept is included.
"""

import socket
import struct
import threading
import time

PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_RAW = 101
SNAPLEN = 65535
_KEEP = 1000

_lock = threading.Lock()
_packets = []


def clear():
    with _lock:
        _packets.clear()


def count() -> int:
    with _lock:
        return len(_packets)


def snapshot() -> list:
    with _lock:
        return list(_packets)


def facing(peer: str, port: int = 1) -> str:
    """Address this host uses to reach peer.

    getsockname on an unconnected UDP socket stays 0.0.0.0 after sendto.
    A CoA socket bound to 0.0.0.0 does the same. Connecting a spare socket
    asks the route table and sends nothing. A hostname is resolved the
    same way. The port does not matter for an ordinary route.
    """
    host = str(peer or '').strip()
    if not host:
        return '0.0.0.0'
    try:
        probe_port = int(port) or 1
    except (TypeError, ValueError):
        probe_port = 1
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect((host, probe_port))
        found = probe.getsockname()[0]
    except OSError:
        return '0.0.0.0'
    finally:
        probe.close()
    return found or '0.0.0.0'


def endpoint(ip: str, port: int, peer: str) -> tuple:
    """Use ip unless it is the wildcard, in which case use the route to peer."""
    if ip and ip != '0.0.0.0':
        return ip, int(port or 0) & 0xFFFF
    return facing(peer), int(port or 0) & 0xFFFF


def note(src_ip, src_port, dst_ip, dst_port, payload: bytes, proto: str = 'udp', when=None):
    """Remember one datagram. Empty payloads are ignored. The oldest drop off."""
    payload = bytes(payload or b'')
    if not payload:
        return
    item = {
        'ts': time.time() if when is None else float(when),
        'src_ip': src_ip or '0.0.0.0',
        'src_port': int(src_port or 0) & 0xFFFF,
        'dst_ip': dst_ip or '0.0.0.0',
        'dst_port': int(dst_port or 0) & 0xFFFF,
        'payload': payload,
        'proto': 'tcp' if proto == 'tcp' else 'udp',
    }
    with _lock:
        _packets.append(item)
        if len(_packets) > _KEEP:
            del _packets[:len(_packets) - _KEEP]


def build(packets=None) -> bytes:
    """Classic pcap. An empty list is a valid file with no packets."""
    if packets is None:
        packets = snapshot()
    out = bytearray(struct.pack('<IHHiIII', PCAP_MAGIC, 2, 4, 0, 0, SNAPLEN, LINKTYPE_RAW))
    seqs = {}
    for index, pkt in enumerate(packets, start=1):
        seq, ack = 0, 0
        if pkt['proto'] == 'tcp':
            forward = (pkt['src_ip'], pkt['src_port'], pkt['dst_ip'], pkt['dst_port'])
            reverse = (pkt['dst_ip'], pkt['dst_port'], pkt['src_ip'], pkt['src_port'])
            seq = seqs.get(forward, 1)
            ack = seqs.get(reverse, 1)
            seqs[forward] = (seq + len(pkt['payload'])) & 0xFFFFFFFF
        datagram = _wrap(pkt, index, seq, ack)
        sec = int(pkt['ts'])
        usec = int(round((float(pkt['ts']) - sec) * 1_000_000))
        if usec >= 1_000_000:
            sec += 1
            usec -= 1_000_000
        if usec < 0:
            usec = 0
        kept = datagram[:SNAPLEN]
        out += struct.pack('<IIII', sec & 0xFFFFFFFF, usec, len(kept), len(datagram))
        out += kept
    return bytes(out)


def _ip(text: str) -> bytes:
    try:
        return socket.inet_aton(str(text))
    except OSError:
        return b'\x00\x00\x00\x00'


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ipv4(src: str, dst: str, proto: int, length: int, ident: int) -> bytes:
    header = bytearray(20)
    header[0] = 0x45
    struct.pack_into('!HHHBBH', header, 2, length, ident & 0xFFFF, 0x4000, 64, proto, 0)
    header[12:16] = _ip(src)
    header[16:20] = _ip(dst)
    struct.pack_into('!H', header, 10, _checksum(header))
    return bytes(header)


def _wrap(pkt: dict, ident: int, seq: int, ack: int) -> bytes:
    payload = pkt['payload']
    if pkt['proto'] == 'tcp':
        overhead = 40
        payload = payload[:SNAPLEN - overhead]
        segment = _tcp(pkt, payload, seq, ack)
        return _ipv4(pkt['src_ip'], pkt['dst_ip'], 6, 20 + len(segment), ident) + segment
    overhead = 28
    payload = payload[:SNAPLEN - overhead]
    udp_len = 8 + len(payload)
    udp = struct.pack('!HHHH', pkt['src_port'], pkt['dst_port'], udp_len, 0) + payload
    return _ipv4(pkt['src_ip'], pkt['dst_ip'], 17, 20 + len(udp), ident) + udp


def _tcp(pkt: dict, payload: bytes, seq: int, ack: int) -> bytes:
    header = struct.pack(
        '!HHIIBBHHH',
        pkt['src_port'],
        pkt['dst_port'],
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        5 << 4,
        0x18,  # PSH, ACK. Enough for Wireshark to show the payload.
        65535,
        0,
        0,
    )
    pseudo = _ip(pkt['src_ip']) + _ip(pkt['dst_ip']) + struct.pack('!BBH', 0, 6, len(header) + len(payload))
    checksum = _checksum(pseudo + header + payload)
    if checksum == 0:
        checksum = 0xFFFF
    return header[:16] + struct.pack('!H', checksum) + header[18:] + payload
