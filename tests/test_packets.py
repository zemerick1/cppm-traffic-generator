"""Packet construction, without a ClearPass to talk to."""

import hashlib
import hmac
import socket
import struct
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))

import capture
import certs
import coa
import peap
import radius_client as radius
import show
import tacacs_client as tacacs


class RadiusTests(unittest.TestCase):
    def test_password_roundtrip(self):
        secret = b'lab-secret'
        authenticator = b'0123456789abcdef'
        hidden = radius.encrypt_password(secret, authenticator, '64-49-7D-6E-27-1F')
        self.assertEqual(len(hidden) % 16, 0)
        self.assertEqual(radius.decrypt_password(secret, authenticator, hidden), b'64-49-7D-6E-27-1F')

    def test_access_request_is_signed_and_hides_the_password(self):
        cue = {
            'method': 'mac',
            'randomMac': False,
            'clientMac': '64:49:7d:6e:27:1f',
            'macFormat': 'AA-BB-CC-DD-EE-FF',
            'nasIdentifier': 'Instant-AP',
            'nasIp': '192.168.50.22',
            'nasPortType': 19,
            'serviceType': 1,
            'framedMtu': 1200,
            'ssid': 'Home-Net',
            'apMac': 'f6:84:ca:55:65:3d',
        }
        packet, authenticator = radius.build_access_request('lab-secret', cue, radius.identity_for(cue))
        self.assertEqual(packet[0], radius.ACCESS_REQUEST)
        self.assertEqual(packet[4:20], authenticator)
        attrs = dict(radius.parse_attributes(packet))
        self.assertEqual(attrs[radius.ATTR_USER_NAME], b'64-49-7D-6E-27-1F')
        self.assertEqual(attrs[radius.ATTR_NAS_IDENTIFIER], b'Instant-AP')
        self.assertEqual(
            radius.decrypt_password(b'lab-secret', authenticator, attrs[radius.ATTR_USER_PASSWORD]),
            b'64-49-7D-6E-27-1F',
        )
        unsigned = bytearray(packet)
        offset = 20
        while offset + 2 <= len(unsigned):
            if unsigned[offset] == radius.ATTR_MESSAGE_AUTH:
                unsigned[offset + 2:offset + 18] = b'\x00' * 16
                break
            offset += unsigned[offset + 1]
        digest = hmac.new(b'lab-secret', bytes(unsigned), hashlib.md5).digest()
        self.assertEqual(attrs[radius.ATTR_MESSAGE_AUTH], digest)

    def test_accounting_signature_matches_freeradius(self):
        """HMAC while the authenticator is still zero, then MD5 with the signature filled in."""
        cue = {'nasIdentifier': 'Instant-AP', 'nasPortType': 19}
        who = {'username': 'demo', 'calling': 'AA-BB-CC-DD-EE-FF', 'apMac': ''}
        secret = b'lab-secret'
        packet = radius.build_accounting('lab-secret', cue, who, 'sess-1', b'')
        self.assertEqual(packet[0], radius.ACCOUNTING_REQUEST)
        blank = bytearray(packet)
        blank[4:20] = b'\x00' * 16
        ma_at = None
        offset = 20
        while offset + 2 <= len(blank):
            if blank[offset] == radius.ATTR_MESSAGE_AUTH:
                ma_at = offset
                break
            offset += blank[offset + 1]
        self.assertIsNotNone(ma_at)
        signature = bytes(blank[ma_at + 2:ma_at + 18])
        blank[ma_at + 2:ma_at + 18] = b'\x00' * 16
        self.assertEqual(hmac.new(secret, bytes(blank), hashlib.md5).digest(), signature)
        blank[ma_at + 2:ma_at + 18] = signature
        self.assertEqual(hashlib.md5(bytes(blank) + secret).digest(), packet[4:20])
        # MD5 taken while the signature was still zero is the order ClearPass rejects.
        blank[ma_at + 2:ma_at + 18] = b'\x00' * 16
        self.assertNotEqual(hashlib.md5(bytes(blank) + secret).digest(), packet[4:20])

    def test_accept_keeps_a_session_id_when_accounting_is_off(self):
        outcome = {
            'result': 'accept',
            'detail': 'ok',
            'summary': {'result': 'accept', 'class': b''},
            'identity': {'username': 'capesensor', 'calling': 'CA-40-DB-64-97-BA'},
        }
        radius.finish_accounting({'radiusSecret': 'lab-secret', 'host': '127.0.0.1'}, {'accounting': False}, outcome)
        self.assertTrue(outcome['acctSessionId'].startswith('cue-'))
        self.assertEqual(outcome['detail'], 'ok')

    def test_accounting_carries_framed_ip_and_nas_port(self):
        cue = {
            'nasIdentifier': 'Instant-AP',
            'nasPortType': 19,
            'nasPort': 7,
            'extra': [{'name': 'Framed-IP-Address', 'value': '192.168.50.23'}],
        }
        who = {'username': '8E-D8-F5-27-0E-79', 'calling': '8E-D8-F5-27-0E-79'}
        packet = radius.build_accounting('lab-secret', cue, who, 'cue-1', b'')
        attrs = dict(radius.parse_attributes(packet))
        self.assertEqual(attrs[8], socket.inet_aton('192.168.50.23'))
        self.assertEqual(attrs[5], struct.pack('!I', 7))
        self.assertEqual(attrs[radius.ATTR_SERVICE_TYPE], struct.pack('!I', 1))
        self.assertEqual(attrs[radius.ATTR_ACCT_AUTHENTIC], struct.pack('!I', 1))
        self.assertEqual(attrs[radius.ATTR_ACCT_DELAY], struct.pack('!I', 0))
        self.assertAlmostEqual(struct.unpack('!I', attrs[radius.ATTR_EVENT_TIMESTAMP])[0], int(time.time()), delta=5)
        self.assertIn(radius.ATTR_EVENT_TIMESTAMP, dict(radius.parse_attributes(
            radius.build_access_request('lab-secret', cue, radius.identity_for({
                'method': 'mac', 'randomMac': False, 'clientMac': '8e:d8:f5:27:0e:79',
                'macFormat': 'AA-BB-CC-DD-EE-FF', **cue,
            }))[0]
        )))

    def test_accounting_carries_the_aruba_vendor_attributes(self):
        cue = {
            'ssid': 'Home-Net',
            'nasIdentifier': 'Instant-AP',
            'nasPortType': 19,
        }
        who = {
            'username': 'capesensor',
            'calling': '28-DE-65-BA-43-E4',
            'apMac': 'aabbccddeeff',
        }
        packet = radius.build_accounting('lab-secret', cue, who, 'cue-1', b'')
        vendors = [value for attr_type, value in radius.parse_attributes(packet) if attr_type == 26]
        essid = struct.pack('!IBB', radius.ARUBA, radius.ARUBA_ESSID, 2 + len(b'Home-Net')) + b'Home-Net'
        port = struct.pack('!IBB', radius.ARUBA, radius.ARUBA_PORT_ID, 2 + len(b'AA:BB:CC:DD:EE:FF')) + b'AA:BB:CC:DD:EE:FF'
        self.assertIn(essid, vendors)
        self.assertIn(port, vendors)
        bare = radius.build_accounting('lab-secret', {'nasPortType': 19}, {'username': 'capesensor', 'apMac': ''}, 'cue-1', b'')
        bare_vendors = [value for attr_type, value in radius.parse_attributes(bare) if attr_type == 26]
        self.assertEqual(bare_vendors, [])

    def test_extra_attributes_are_encoded(self):
        cue = {
            'method': 'pap',
            'username': 'demo',
            'password': 'secret',
            'nasIdentifier': 'Instant-AP',
            'nasPortType': 19,
            'extra': [
                {'name': 'Filter-Id', 'value': 'lab'},
                {'name': 'Aruba-User-Role', 'value': 'guest'},
            ],
        }
        packet, _ = radius.build_access_request('lab-secret', cue, radius.identity_for(cue))
        attrs = radius.parse_attributes(packet)
        self.assertIn((radius.ATTR_FILTER_ID, b'lab'), attrs)
        view = radius.attribute_view(packet)
        self.assertIn({'name': 'User-Password', 'value': 'hidden'}, view)
        self.assertIn({'name': 'User-Name', 'value': 'demo'}, view)
        self.assertIn({'name': 'Filter-Id', 'value': 'lab'}, view)
        self.assertIn({'name': 'Message-Authenticator', 'value': 'present'}, view)
        role = b'guest'
        vsa = struct.pack('!IBB', radius.ARUBA, radius.ARUBA_USER_ROLE, 2 + len(role)) + role
        self.assertIn((radius.ATTR_VENDOR, vsa), attrs)
        args = radius.eapol_arguments(cue)
        self.assertEqual(args[1], '11:s:lab')
        self.assertTrue(args[3].startswith('26:x:'))
        with self.assertRaises(ValueError):
            radius.encode_named('User-Password', 'nope')

    def test_eapol_accept_shows_the_returned_role(self):
        role = b'authenticated'
        blob = struct.pack('!IBB', radius.ARUBA, radius.ARUBA_USER_ROLE, 2 + len(role)) + role
        output = (
            'RADIUS message: code=1 (Access-Request) identifier=1 length=120\n'
            '   Attribute 4 (NAS-IP-Address) length=6\n'
            '      Value: 127.0.0.1\n'
            '   Attribute 31 (Calling-Station-Id) length=20\n'
            "      Value: 'EE-1F-A2-94-CD-E3'\n"
            'RADIUS message: code=11 (Access-Challenge) identifier=1 length=40\n'
            '   Attribute 79 (EAP-Message) length=4\n'
            '      Value: 01010004\n'
            'RADIUS message: code=2 (Access-Accept) identifier=1 length=80\n'
            '   Attribute 1 (User-Name) length=8\n'
            "      Value: 'zemerick'\n"
            f'   Attribute 26 (Vendor-Specific) length={2 + len(blob)}\n'
            f'      Value: {blob.hex()}\n'
            '   Attribute 79 (EAP-Message) length=4\n'
            '      Value: 03010004\n'
        )
        summary = peap.summarize_eapol(output)
        self.assertEqual(summary['role'], 'authenticated')
        self.assertIn({'name': 'User-Name', 'value': 'zemerick'}, summary['attributes'])
        self.assertIn({'name': 'Aruba-User-Role', 'value': 'authenticated'}, summary['attributes'])
        self.assertFalse(any(item['name'] in ('NAS-IP-Address', 'Calling-Station-Id', 'EAP-Message') for item in summary['attributes']))
        detail = radius.describe(summary, 73)
        self.assertIn('Aruba-User-Role authenticated', detail)
        sent, received = peap.exchange_view(output)
        self.assertEqual(sent[0]['label'], 'Access-Request')
        self.assertIn({'name': 'NAS-IP-Address', 'value': '127.0.0.1'}, sent[0]['attributes'])
        self.assertIn({'name': 'Calling-Station-Id', 'value': 'EE-1F-A2-94-CD-E3'}, sent[0]['attributes'])
        self.assertEqual(received[0]['label'], 'Access-Accept')
        self.assertIn({'name': 'Aruba-User-Role', 'value': 'authenticated'}, received[0]['attributes'])
        self.assertFalse(any(item['name'] == 'NAS-IP-Address' for item in received[0]['attributes']))
        self.assertNotIn('User-Name', detail)
        self.assertIn('73 ms', detail)

    def test_reply_summary_reads_aruba_role(self):
        role = b'employee'
        vsa = struct.pack('!IBB', radius.ARUBA, radius.ARUBA_USER_ROLE, 2 + len(role)) + role
        body = radius._attr(radius.ATTR_VENDOR, vsa) + radius._string(radius.ATTR_REPLY_MESSAGE, 'ok')
        packet = struct.pack('!BBH', radius.ACCESS_ACCEPT, 1, 20 + len(body)) + (b'\x00' * 16) + body
        summary = radius.summarize_reply(packet)
        self.assertEqual(summary['result'], 'accept')
        self.assertEqual(summary['role'], 'employee')
        self.assertEqual(summary['reply'], 'ok')


class EapConfigTests(unittest.TestCase):
    def test_called_station_is_the_ap_mac_without_the_ssid(self):
        who = radius.identity_for({
            'method': 'pap',
            'username': 'capesensor',
            'apMac': '5E:6A:16:7B:A5:91',
            'ssid': 'Home-Net',
            'clientMac': '64-49-7D-6E-27-1F',
            'macFormat': 'AA-BB-CC-DD-EE-FF',
        })
        self.assertEqual(who['called'], '5E6A167BA591')

    def test_mac_access_carries_this_host_when_nas_ip_is_empty(self):
        target = {'host': '192.168.1.10', 'radiusPort': 1812}
        original = {
            'method': 'mac',
            'randomMac': False,
            'clientMac': 'ce:ac:ec:13:82:ee',
            'macFormat': 'AA-BB-CC-DD-EE-FF',
            'nasIp': '',
        }
        cue = radius.with_nas_ip(target, original)
        self.assertEqual(original['nasIp'], '')
        # The address is whichever one this host uses to reach the target.
        # Pinning the lab's 192.168.1.54 fails on any other route, including CI.
        self.assertTrue(cue['nasIp'])
        self.assertFalse(cue['nasIp'].startswith('127.'))
        packet, _ = radius.build_access_request('lab-secret', cue, radius.identity_for(cue))
        attrs = dict(radius.parse_attributes(packet))
        self.assertEqual(attrs[radius.ATTR_NAS_IP], socket.inet_aton(cue['nasIp']))

    def test_eapol_sends_this_host_when_nas_ip_is_empty(self):
        target = {'host': '192.168.1.10', 'radiusPort': 1812, 'radiusSecret': 'lab-secret', 'timeoutMs': 8000}
        cue = {'method': 'peap', 'nasIp': '', 'nasPortType': 19, 'serviceType': 1, 'framedMtu': 1200}
        found = peap.wire_nas_ip(target, cue)
        self.assertTrue(found)
        self.assertFalse(found.startswith('127.'))
        args = peap._arguments(target, cue, {'calling': '28-DE-65-BA-43-E4', 'called': '', 'apMac': ''}, '/tmp/eap.conf')
        nas = [args[index + 1] for index, item in enumerate(args) if item == '-N' and args[index + 1].startswith('4:x:')]
        self.assertEqual(nas, ['4:x:' + socket.inet_aton(found).hex()])
        extras = [args[index + 1] for index, item in enumerate(args) if item == '-N']
        self.assertIn('5:d:0', extras)
        stamps = [item for item in extras if item.startswith('55:d:')]
        self.assertEqual(len(stamps), 1)
        self.assertAlmostEqual(int(stamps[0].split(':')[-1]), int(time.time()), delta=5)

    def test_eapol_keeps_a_nas_ip_the_operator_typed(self):
        target = {'host': '192.168.1.10', 'radiusPort': 1812, 'radiusSecret': 'lab-secret'}
        cue = {'nasIp': '192.168.50.22', 'nasPortType': 19, 'serviceType': 1, 'framedMtu': 1200}
        self.assertEqual(peap.wire_nas_ip(target, cue), '192.168.50.22')

    def test_each_method_builds_the_network_block(self):
        who = {'username': 'zemerick', 'password': 'secret'}
        peap_conf = peap._config(who, {'method': 'peap', 'ssid': 'Demo-Net'}, {})
        self.assertIn('eap=PEAP', peap_conf)
        self.assertIn('phase2="auth=MSCHAPV2"', peap_conf)
        self.assertIn('identity="zemerick"', peap_conf)

        tls = peap._config(who, {'method': 'tls'}, {
            'user_cert': '/tmp/user.pem',
            'user_key': '/tmp/user.key',
        })
        self.assertIn('eap=TLS', tls)
        self.assertIn('client_cert="/tmp/user.pem"', tls)
        self.assertIn('private_key="/tmp/user.key"', tls)
        self.assertNotIn('password=', tls)

        password = peap._config(who, {'method': 'teap', 'inner': 'mschapv2'}, {})
        self.assertIn('eap=TEAP', password)
        self.assertIn('anonymous_identity="anonymous"', password)
        self.assertIn('phase1="teap_provisioning=0 tls_disable_time_checks=1"', password)
        self.assertIn('phase2="auth=MSCHAPV2"', password)
        self.assertNotIn('client_cert', password)

        chained = peap._config(who, {
            'method': 'teap',
            'inner': 'machine-tls-user-tls',
            'machineName': 'host/lab-pc',
        }, {
            'user_cert': '/tmp/user.pem',
            'user_key': '/tmp/user.key',
            'machine_cert': '/tmp/machine.pem',
            'machine_key': '/tmp/machine.key',
            'ca': '/tmp/server-ca.pem',
        })
        self.assertIn('phase2="auth=TLS"', chained)
        self.assertIn('client_cert2="/tmp/user.pem"', chained)
        self.assertIn('private_key2="/tmp/user.key"', chained)
        self.assertIn('machine_identity="host/lab-pc"', chained)
        self.assertIn('machine_phase2="auth=TLS"', chained)
        self.assertIn('machine_client_cert="/tmp/machine.pem"', chained)
        self.assertIn('machine_private_key="/tmp/machine.key"', chained)
        self.assertIn('ca_cert="/tmp/server-ca.pem"', chained)
        self.assertIn('ca_cert2="/tmp/server-ca.pem"', chained)
        self.assertIn('machine_ca_cert="/tmp/server-ca.pem"', chained)
        self.assertNotIn('password=', chained)
        with self.assertRaises(ValueError):
            peap._config(who, {'method': 'teap', 'inner': 'peap'}, {})


class CertTests(unittest.TestCase):
    def test_lab_ca_signs_user_and_machine_names(self):
        import subprocess
        import tempfile
        ca = certs.generate_ca()
        self.assertIn('BEGIN CERTIFICATE', ca['cert'])
        self.assertIn('PRIVATE KEY', ca['key'])
        issued = {
            'user': certs.issue_client(ca['cert'], ca['key'], 'zemerick', 'user'),
            'machine': certs.issue_client(ca['cert'], ca['key'], 'host/lab-pc', 'machine'),
            'account': certs.issue_client(ca['cert'], ca['key'], 'HOST$', 'machine'),
        }
        self.assertIn('CN=zemerick', issued['user']['subject'])
        self.assertIn('CN=host/lab-pc', issued['machine']['subject'])
        self.assertIn('CN=HOST$', issued['account']['subject'])
        with tempfile.TemporaryDirectory() as directory:
            ca_path = directory + '/ca.pem'
            with open(ca_path, 'w', encoding='utf-8') as handle:
                handle.write(ca['cert'])
            for item in issued.values():
                path = directory + '/client.pem'
                with open(path, 'w', encoding='utf-8') as handle:
                    handle.write(item['cert'])
                verified = subprocess.run(
                    ['openssl', 'verify', '-CAfile', ca_path, path],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(verified.returncode, 0, verified.stderr)
                text = subprocess.run(
                    ['openssl', 'x509', '-in', path, '-noout', '-ext', 'subjectAltName,extendedKeyUsage'],
                    capture_output=True, text=True, check=False,
                )
                self.assertIn('TLS Web Client Authentication', text.stdout)
                self.assertIn('UPN:', text.stdout)
        with self.assertRaises(ValueError):
            certs.issue_client(ca['cert'], ca['key'], 'host/lab-pc', 'router')
        with self.assertRaises(ValueError):
            certs.issue_client(ca['cert'], ca['key'], 'bad;name', 'user')


class TacacsTests(unittest.TestCase):
    def test_timeout_says_whether_tcp_connected(self):
        refused = tacacs._tacacs_io('192.168.1.10', 49, ConnectionRefusedError(111, 'Connection refused'), False)
        self.assertIn('connection refused', str(refused))
        silent = tacacs._tacacs_io('192.168.1.10', 49, socket.timeout('timed out'), True, timeout=30)
        self.assertIn('no TACACS+ reply', str(silent))
        self.assertIn('30s', str(silent))

    def test_pap_authentication_uses_minor_version_1(self):
        self.assertEqual(tacacs._authen_version(False), 0xC0)
        self.assertEqual(tacacs._authen_version(True), 0xC1)
        packet = tacacs._pack(tacacs._authen_version(True), tacacs.AUTHEN, 1, 1, b'key', b'body-bytes')
        self.assertEqual(packet[0], 0xC1)
        down = tacacs._tacacs_io('192.168.1.10', 49, socket.timeout('timed out'), False)
        self.assertIn('TCP connection timed out', str(down))

    def test_obfuscation_is_reversible(self):
        body = b'cmd*\x00priv'
        key = b'tacacs-key'
        hidden = tacacs.obfuscate(0xAABBCCDD, key, tacacs.VER_MINOR1, 1, body)
        self.assertNotEqual(hidden, body)
        self.assertEqual(tacacs.obfuscate(0xAABBCCDD, key, tacacs.VER_MINOR1, 1, hidden), body)

    def test_shell_login_arguments(self):
        self.assertEqual(tacacs.split_args('cmd*\npriv-lvl=15\n'), ['cmd*', 'priv-lvl=15'])
        with self.assertRaises(ValueError):
            tacacs.split_args('not-a-pair')

    def test_author_body_starts_with_method_not_flags(self):
        body = tacacs._author_request(15, tacacs.TYPE_ASCII, 'admin', 'vty0', '', ['service=shell', 'cmd*'])
        self.assertEqual(body[0], tacacs.AUTHEN_METH_TACACS)
        self.assertEqual(body[1], 15)
        self.assertEqual(body[7], 2)

    def test_accounting_body_starts_with_flags(self):
        body = tacacs._acct_request(
            tacacs.ACCT_STOP, 15, tacacs.TYPE_ASCII, 'admin', 'vty0', '',
            ['service=shell', 'cmd=configure terminal <cr>'],
        )
        self.assertEqual(body[0], tacacs.ACCT_STOP)
        self.assertEqual(body[1], tacacs.AUTHEN_METH_TACACS)
        self.assertIn(b'cmd=configure terminal <cr>', body)


class ShowTests(unittest.TestCase):
    def test_missing_clearpass_address_lands_on_the_tape(self):
        before = max([0] + [event['id'] for event in show.events_after(0)])
        show.execute({'host': '   '}, {'protocol': 'radius', 'label': 'Wireless MAC-auth', 'method': 'mac'})
        fresh = show.events_after(before)
        self.assertEqual(len(fresh), 1)
        self.assertEqual(fresh[0]['result'], 'error')
        self.assertIn('ClearPass', fresh[0]['detail'])
        self.assertGreater(fresh[0]['epoch'], 0)


class CoaTests(unittest.TestCase):
    def tearDown(self):
        coa.configure('', 0, False, None)
        coa.clear()

    def _assert_signed(self, reply, request_auth, secret):
        packet = bytearray(reply)
        saved = bytes(packet[4:20])
        offset = 20
        ma_at = None
        while offset + 2 <= len(packet):
            if packet[offset] == 80:
                ma_at = offset
                break
            offset += packet[offset + 1]
        saved_ma = bytes(packet[ma_at + 2:ma_at + 18])
        packet[4:20] = request_auth
        packet[ma_at + 2:ma_at + 18] = b'\x00' * 16
        digest = hmac.new(secret, packet, hashlib.md5).digest()
        packet[ma_at + 2:ma_at + 18] = saved_ma
        expect = hashlib.md5(bytes(packet) + secret).digest()
        self.assertEqual(digest, saved_ma)
        self.assertEqual(expect, saved)

    def test_ack_matches_a_calling_station_in_another_mac_format(self):
        coa.remember({
            'label': 'Employee 802.1X',
            'username': 'zemerick',
            'calling': 'AA-BB-CC-DD-EE-FF',
            'nas_ip': '192.168.50.22',
            'nas_port': '0',
        })
        role = b'guest'
        packet = coa.build_request(coa.COA_REQUEST, 'lab-secret', [
            coa._attr(1, b'zemerick'),
            coa._attr(31, b'aa:bb:cc:dd:ee:ff'),
            coa._attr(26, struct.pack('!IBB', 14823, 1, 2 + len(role)) + role),
            coa._attr(33, b'proxy-1'),
        ])
        reply, event = coa.decide(packet, 'lab-secret')
        self.assertEqual(reply[0], coa.COA_ACK)
        self.assertEqual(reply[1], packet[1])
        self.assertEqual(event['result'], 'accept')
        self.assertEqual(event['username'], 'zemerick')
        self.assertIn('Employee 802.1X', event['detail'])
        self.assertIn('guest', event['detail'])
        self._assert_signed(reply, packet[4:20], b'lab-secret')
        attrs = dict(radius.parse_attributes(reply))
        self.assertEqual(attrs[33], b'proxy-1')
        self.assertNotIn(101, attrs)

    def test_bad_secret_gets_no_reply(self):
        coa.remember({'username': 'zemerick', 'calling': 'AA-BB-CC-DD-EE-FF'})
        packet = coa.build_request(coa.COA_REQUEST, 'lab-secret', [
            coa._attr(1, b'zemerick'),
            coa._attr(31, b'AA-BB-CC-DD-EE-FF'),
        ])
        reply, event = coa.decide(packet, 'other-secret')
        self.assertIsNone(reply)
        self.assertEqual(event['result'], 'error')
        self.assertIn('authenticator', event['detail'])

    def test_unknown_session_naks(self):
        packet = coa.build_request(coa.DISCONNECT_REQUEST, 'lab-secret', [coa._attr(1, b'nobody')])
        reply, event = coa.decide(packet, 'lab-secret')
        self.assertEqual(reply[0], coa.DISCONNECT_NAK)
        self.assertIn('no matching', event['detail'])
        cause = dict(radius.parse_attributes(reply))[101]
        self.assertEqual(struct.unpack('!I', cause)[0], 503)

    def test_disconnect_forgets_the_session(self):
        coa.remember({'username': 'zemerick', 'calling': 'AABBCCDDEEFF'})
        packet = coa.build_request(coa.DISCONNECT_REQUEST, 'lab-secret', [
            coa._attr(31, b'aa-bb-cc-dd-ee-ff'),
        ])
        reply, event = coa.decide(packet, 'lab-secret')
        self.assertEqual(reply[0], coa.DISCONNECT_ACK)
        self.assertEqual(event['received'][0]['label'], 'Disconnect-Request')
        self.assertIn({'name': 'Calling-Station-Id', 'value': 'aa-bb-cc-dd-ee-ff'}, event['received'][0]['attributes'])
        self.assertEqual(event['sent'][0]['label'], 'Disconnect-ACK')
        again, event = coa.decide(packet, 'lab-secret')
        self.assertEqual(again[0], coa.DISCONNECT_NAK)
        self.assertIn('no matching', event['detail'])

    def test_two_sessions_need_a_calling_station(self):
        coa.remember({'username': 'zemerick', 'calling': 'AA-BB-CC-DD-EE-01'})
        coa.remember({'username': 'zemerick', 'calling': 'AA-BB-CC-DD-EE-02'})
        broad = coa.build_request(coa.COA_REQUEST, 'lab-secret', [coa._attr(1, b'zemerick')])
        reply, event = coa.decide(broad, 'lab-secret')
        self.assertEqual(reply[0], coa.COA_NAK)
        self.assertIn('2 sessions', event['detail'])
        cause = dict(radius.parse_attributes(reply))[101]
        self.assertEqual(struct.unpack('!I', cause)[0], 508)
        narrow = coa.build_request(coa.COA_REQUEST, 'lab-secret', [
            coa._attr(1, b'zemerick'),
            coa._attr(31, b'AA:BB:CC:DD:EE:02'),
        ])
        reply2, event2 = coa.decide(narrow, 'lab-secret')
        self.assertEqual(reply2[0], coa.COA_ACK)
        self.assertEqual(event2['result'], 'accept')

    def test_a_request_without_an_identity_is_a_nak(self):
        coa.remember({'username': 'zemerick', 'calling': 'AA-BB-CC-DD-EE-FF', 'nas_ip': '10.0.0.1'})
        packet = coa.build_request(coa.COA_REQUEST, 'lab-secret', [coa._attr(4, socket.inet_aton('10.0.0.1'))])
        reply, event = coa.decide(packet, 'lab-secret')
        self.assertEqual(reply[0], coa.COA_NAK)
        cause = dict(radius.parse_attributes(reply))[101]
        self.assertEqual(struct.unpack('!I', cause)[0], 402)
        self.assertIn('calling station', event['detail'])

    def test_framed_ip_alone_matches_the_session(self):
        coa.remember({
            'username': '8E-D8-F5-27-0E-79',
            'calling': '8E-D8-F5-27-0E-79',
            'framed_ip': '192.168.50.23',
            'label': 'Wireless MAC-auth',
        })
        packet = coa.build_request(coa.COA_REQUEST, 'lab-secret', [
            coa._attr(8, socket.inet_aton('192.168.50.23')),
        ])
        reply, event = coa.decide(packet, 'lab-secret')
        self.assertEqual(reply[0], coa.COA_ACK)
        self.assertEqual(event['username'], '8E-D8-F5-27-0E-79')

    def test_wireless_template_omits_message_authenticator(self):
        """ArubaOS Wireless - Terminate Session is Calling-Station-Id and nothing else."""
        coa.remember({
            'label': 'Wireless MAC-auth',
            'username': 'AA-E6-B3-51-43-20',
            'calling': 'AA-E6-B3-51-43-20',
            'nas_ip': '192.168.50.22',
            'nas_port': '0',
            'framed_ip': '192.168.50.23',
            'acct_session_id': 'cue-1797947859-7ec761',
        })
        packet = coa.build_request(coa.DISCONNECT_REQUEST, 'lab-secret', [
            coa._attr(31, b'aae6b3514320'),
        ], message_authenticator=False)
        self.assertNotIn(80, dict(radius.parse_attributes(packet)))
        reply, event = coa.decide(packet, 'lab-secret')
        self.assertEqual(reply[0], coa.DISCONNECT_ACK)
        self.assertEqual(event['result'], 'accept')
        self.assertIn('Wireless MAC-auth', event['detail'])
        wrong, dropped = coa.decide(packet, 'other-secret')
        self.assertIsNone(wrong)
        self.assertIn('authenticator', dropped['detail'])

    def test_switch_template_nas_values_do_not_veto(self):
        coa.remember({
            'label': 'Wireless MAC-auth',
            'username': 'AA-E6-B3-51-43-20',
            'calling': 'AA-E6-B3-51-43-20',
            'nas_ip': '192.168.50.22',
            'nas_port': '0',
        })
        packet = coa.build_request(coa.DISCONNECT_REQUEST, 'lab-secret', [
            coa._attr(1, b'AA-E6-B3-51-43-20'),
            coa._attr(31, b'aae6b3514320'),
            coa._attr(5, struct.pack('!I', 0)),
            coa._attr(4, socket.inet_aton('192.168.1.54')),
            coa._attr(55, struct.pack('!I', int(time.time()))),
        ], message_authenticator=False)
        reply, event = coa.decide(packet, 'lab-secret')
        self.assertEqual(reply[0], coa.DISCONNECT_ACK)
        self.assertEqual(event['username'], 'AA-E6-B3-51-43-20')

    def test_guest_session_id_does_not_hide_the_calling_station(self):
        coa.remember({
            'username': 'AA-E6-B3-51-43-20',
            'calling': 'AA-E6-B3-51-43-20',
            'acct_session_id': 'cue-1797947859-7ec761',
        })
        packet = coa.build_request(coa.COA_REQUEST, 'lab-secret', [
            coa._attr(44, b'R0000027d-01-6b2a81d3'),
            coa._attr(31, b'aae6b3514320'),
            coa._attr(11, b'guest'),
        ], message_authenticator=False)
        reply, event = coa.decide(packet, 'lab-secret')
        self.assertEqual(reply[0], coa.COA_ACK)
        self.assertIn('guest', event['detail'])

    def test_class_session_id_matches_on_its_own(self):
        klass = b'\x01\x02' + b'R0000027d-01-6b2a81d3'
        coa.remember({
            'username': 'AA-E6-B3-51-43-20',
            'calling': 'AA-E6-B3-51-43-20',
            'acct_session_id': 'cue-1797947859-7ec761',
            'class': klass.hex(),
        })
        packet = coa.build_request(coa.DISCONNECT_REQUEST, 'lab-secret', [
            coa._attr(44, b'R0000027d-01-6b2a81d3'),
        ])
        reply, event = coa.decide(packet, 'lab-secret')
        self.assertEqual(reply[0], coa.DISCONNECT_ACK)
        self.assertEqual(event['username'], 'AA-E6-B3-51-43-20')
        missed = coa.build_request(coa.DISCONNECT_REQUEST, 'lab-secret', [
            coa._attr(44, b'R00000000-00-00000000'),
        ])
        reply2, event2 = coa.decide(missed, 'lab-secret')
        self.assertEqual(reply2[0], coa.DISCONNECT_NAK)
        self.assertIn('R00000000-00-00000000', event2['detail'])

    def test_realm_on_the_username_still_matches(self):
        coa.remember({'username': 'zemerick', 'calling': 'AA-BB-CC-DD-EE-FF', 'label': 'Wireless'})
        packet = coa.build_request(coa.COA_REQUEST, 'lab-secret', [coa._attr(1, b'CORP\\zemerick')])
        reply, event = coa.decide(packet, 'lab-secret')
        self.assertEqual(reply[0], coa.COA_ACK)
        self.assertEqual(event['username'], 'zemerick')

    def test_listener_answers_udp(self):
        events = []
        coa.remember({'username': 'zemerick', 'calling': 'AA-BB-CC-DD-EE-FF', 'label': 'Wireless'})
        coa.configure('lab-secret', 0, True, events.append)
        port = coa.status()['port']
        self.assertGreater(port, 0)
        # An ephemeral test bind must not also take 1700 and 5999.
        self.assertEqual(coa.status()['ports'], [port])
        packet = coa.build_request(coa.COA_REQUEST, 'lab-secret', [coa._attr(31, b'AA-BB-CC-DD-EE-FF')])
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(2)
            sock.sendto(packet, ('127.0.0.1', port))
            reply, _addr = sock.recvfrom(4096)
        finally:
            sock.close()
        self.assertEqual(reply[0], coa.COA_ACK)
        for _ in range(20):
            if events:
                break
            time.sleep(0.05)
        self.assertEqual(events[0]['result'], 'accept')
        self.assertEqual(events[0]['username'], 'zemerick')
        self.assertTrue(events[0]['detail'].startswith(f'UDP {port} ·'))

    def test_configured_port_also_watches_fallback_ports(self):
        coa.configure('lab-secret', 0, False, None)
        coa.configure('lab-secret', 37990, True, None)
        try:
            ports = coa.status()['ports']
            self.assertEqual(ports[0], 37990)
            self.assertIn(1700, ports)
            self.assertIn(5999, ports)
            self.assertTrue(coa.status()['listening'])
        finally:
            coa.configure('', 0, False, None)
            self.assertFalse(coa.status()['listening'])


def _ones_sum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def _frames(blob: bytes) -> list:
    assert blob[:4] == b'\xd4\xc3\xb2\xa1'
    offset = 24
    frames = []
    while offset + 16 <= len(blob):
        _sec, _usec, included, _orig = struct.unpack_from('<IIII', blob, offset)
        offset += 16
        frames.append(blob[offset:offset + included])
        offset += included
    return frames


class CaptureTests(unittest.TestCase):
    def setUp(self):
        capture.clear()

    def test_empty_file_is_a_classic_pcap_header(self):
        blob = capture.build()
        self.assertEqual(len(blob), 24)
        magic, major, minor, _zone, _sig, snap, link = struct.unpack_from('<IHHiIII', blob)
        self.assertEqual(magic, 0xA1B2C3D4)
        self.assertEqual((major, minor), (2, 4))
        self.assertEqual(snap, 65535)
        self.assertEqual(link, 101)

    def test_udp_frame_carries_the_radius_bytes(self):
        payload = b'\x01\x07' + b'\x00\x14' + b'R' * 16
        capture.note('192.168.1.54', 44000, '192.168.1.10', 1812, payload)
        frames = _frames(capture.build())
        self.assertEqual(len(frames), 1)
        frame = frames[0]
        self.assertEqual(frame[0], 0x45)
        self.assertEqual(frame[9], 17)
        self.assertIn(_ones_sum(frame[:20]), (0xFFFF, 0))
        self.assertEqual(socket.inet_ntoa(frame[12:16]), '192.168.1.54')
        self.assertEqual(socket.inet_ntoa(frame[16:20]), '192.168.1.10')
        src, dst, length, checksum = struct.unpack_from('!HHHH', frame, 20)
        self.assertEqual((src, dst, length, checksum), (44000, 1812, 8 + len(payload), 0))
        self.assertEqual(frame[28:], payload)

    def test_tcp_frames_on_one_flow_advance_the_sequence(self):
        capture.note('192.168.1.54', 51000, '192.168.1.10', 49, b'abc', 'tcp')
        capture.note('192.168.1.54', 51000, '192.168.1.10', 49, b'de', 'tcp')
        frames = _frames(capture.build())
        self.assertEqual(frames[0][9], 6)
        seq1 = struct.unpack_from('!I', frames[0], 24)[0]
        seq2 = struct.unpack_from('!I', frames[1], 24)[0]
        self.assertEqual(seq1, 1)
        self.assertEqual(seq2, 4)
        self.assertEqual(frames[0][40:], b'abc')
        self.assertEqual(frames[1][40:], b'de')
        pseudo = socket.inet_aton('192.168.1.54') + socket.inet_aton('192.168.1.10')
        for frame in frames:
            tcp_and_payload = frame[20:]
            header = pseudo + struct.pack('!BBH', 0, 6, len(tcp_and_payload)) + tcp_and_payload
            self.assertIn(_ones_sum(header), (0xFFFF, 0))

    def test_oldest_packets_drop_and_clear_empties_the_file(self):
        capture.note('10.0.0.1', 1, '10.0.0.2', 2, b'\xaaFIRST')
        for n in range(capture._KEEP):
            capture.note('10.0.0.1', 1, '10.0.0.2', 2, b'\xbb' + n.to_bytes(2, 'big'))
        self.assertEqual(capture.count(), capture._KEEP)
        blob = capture.build()
        self.assertNotIn(b'\xaaFIRST', blob)
        self.assertIn(b'\xbb' + (capture._KEEP - 1).to_bytes(2, 'big'), blob)
        capture.clear()
        self.assertEqual(capture.count(), 0)
        self.assertEqual(len(capture.build()), 24)

    def test_a_bad_address_still_keeps_the_payload(self):
        capture.note('not-an-ip', 1, 'also-bad', 2, b'hi')
        frames = _frames(capture.build())
        self.assertEqual(frames[0][28:], b'hi')
        self.assertEqual(frames[0][12:20], b'\x00' * 8)

    def test_radius_exchange_records_both_directions(self):
        ready = threading.Event()
        holder = {}

        def serve():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(('127.0.0.1', 0))
            holder['port'] = sock.getsockname()[1]
            ready.set()
            data, addr = sock.recvfrom(4096)
            reply = bytearray(data)
            reply[0] = 2
            sock.sendto(reply, addr)
            sock.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.assertTrue(ready.wait(2))
        packet = b'\x01\x09\x00\x14' + b'\x11' * 16
        reply = radius._exchange('127.0.0.1', holder['port'], packet, 2)
        thread.join(2)
        frames = _frames(capture.build())
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[0][28:], packet)
        self.assertEqual(frames[1][28:], reply)
        self.assertEqual(socket.inet_ntoa(frames[0][12:16]), '127.0.0.1')
        self.assertEqual(socket.inet_ntoa(frames[0][16:20]), '127.0.0.1')
        self.assertEqual(socket.inet_ntoa(frames[1][16:20]), '127.0.0.1')
        self.assertEqual(struct.unpack_from('!H', frames[0], 22)[0], holder['port'])

    def test_coa_listener_records_the_request_and_the_ack(self):
        coa.remember({'username': 'zemerick', 'calling': 'AA-BB-CC-DD-EE-FF', 'label': 'Wireless'})
        coa.configure('lab-secret', 0, True, None)
        port = coa.status()['port']
        packet = coa.build_request(coa.COA_REQUEST, 'lab-secret', [coa._attr(31, b'AA-BB-CC-DD-EE-FF')])
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(2)
            sock.sendto(packet, ('127.0.0.1', port))
            reply, _addr = sock.recvfrom(4096)
        finally:
            sock.close()
        self.assertEqual(reply[0], coa.COA_ACK)
        frames = _frames(capture.build())
        payloads = [frame[28:] for frame in frames]
        self.assertIn(packet, payloads)
        self.assertIn(reply, payloads)
        for frame in frames:
            self.assertNotEqual(socket.inet_ntoa(frame[12:16]), '0.0.0.0')
            self.assertNotEqual(socket.inet_ntoa(frame[16:20]), '0.0.0.0')

    def test_tacacs_connection_records_the_tcp_bytes(self):
        ready = threading.Event()
        holder = {}

        def serve():
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            holder['port'] = listener.getsockname()[1]
            ready.set()
            conn, _addr = listener.accept()
            got = b''
            while len(got) < 12:
                got += conn.recv(64)
            length = struct.unpack('!I', got[8:12])[0]
            while len(got) < 12 + length:
                got += conn.recv(64)
            conn.sendall(got)
            conn.close()
            listener.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.assertTrue(ready.wait(2))
        body = b'login'
        packet = tacacs._header(0xC0, 1, 1, 7, body) + body
        conn = tacacs._Conn('127.0.0.1', holder['port'], b'lab', 2)
        try:
            conn.send(packet)
            raw = conn.read()
        finally:
            conn.close()
        thread.join(2)
        self.assertEqual(raw, packet)
        frames = _frames(capture.build())
        self.assertEqual([frame[40:] for frame in frames], [packet, packet])
        self.assertEqual(frames[0][9], 6)
        self.assertEqual(struct.unpack_from('!H', frames[0], 22)[0], holder['port'])
        self.assertEqual(struct.unpack_from('!I', frames[1], 28)[0], 1 + len(packet))

    def test_eap_relay_records_the_access_request_and_the_accept(self):
        ready = threading.Event()
        holder = {}

        def serve():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(('127.0.0.1', 0))
            holder['port'] = sock.getsockname()[1]
            ready.set()
            data, addr = sock.recvfrom(4096)
            holder['got'] = data
            reply = bytearray(data)
            reply[0] = 2
            sock.sendto(reply, addr)
            sock.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.assertTrue(ready.wait(2))
        relay = peap._RadiusRelay('127.0.0.1', holder['port'])
        packet = b'\x01\x09\x00\x14' + b'\x22' * 16
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            client.settimeout(2)
            client.sendto(packet, ('127.0.0.1', relay.port))
            answer = client.recv(4096)
        finally:
            client.close()
            relay.close()
        thread.join(2)
        self.assertEqual(answer[0], 2)
        self.assertEqual(holder['got'], packet)
        frames = _frames(capture.build())
        self.assertEqual([frame[28:] for frame in frames], [packet, bytes(answer)])
        self.assertEqual(socket.inet_ntoa(frames[0][12:16]), '127.0.0.1')
        self.assertEqual(struct.unpack_from('!H', frames[0], 22)[0], holder['port'])


if __name__ == '__main__':
    unittest.main()
