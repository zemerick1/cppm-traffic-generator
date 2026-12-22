"""Packet construction, without a ClearPass to talk to."""

import hashlib
import hmac
import socket
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))

import certs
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


if __name__ == '__main__':
    unittest.main()
