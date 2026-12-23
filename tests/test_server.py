"""The demo sheet's HTTP surface, with no ClearPass on the other end."""

import http.client
import json
import sys
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))

import capture
import show
from server import Handler


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _request(self, method, path, payload=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        body = json.dumps(payload).encode('utf-8') if payload is not None else None
        headers = {'Content-Type': 'application/json'} if body else {}
        conn.request(method, path, body, headers)
        res = conn.getresponse()
        data = res.read()
        conn.close()
        return res.status, res.getheader('Content-Type'), data

    def test_page_and_assets(self):
        status, content_type, body = self._request('GET', '/')
        self.assertEqual(status, 200)
        self.assertIn('text/html', content_type)
        text = body.decode('utf-8')
        self.assertIn('ClearPass Traffic Generator', text)
        self.assertNotIn('demo sheet', text)
        self.assertNotIn('>Cue<', text)
        self.assertIn('/cue.css', text)
        self.assertIn('/cue.js', text)
        status, content_type, script = self._request('GET', '/cue.js')
        self.assertEqual(status, 200)
        self.assertIn('javascript', content_type)
        script_text = script.decode('utf-8')
        self.assertIn('PEAP-MSCHAPv2', script_text)
        self.assertIn('EAP-TLS', script_text)
        self.assertIn('Remove lab CA', text)
        self.assertIn('Listen for CoA', text)
        self.assertIn('Download capture', text)
        self.assertIn('/api/capture.pcap', script_text)
        self.assertIn('/api/capture/clear', script_text)
        self.assertIn("class: 'extra-attrs'", script_text)
        status, _, css = self._request('GET', '/cue.css')
        self.assertEqual(status, 200)
        # The tape grid must not apply to the extra-attribute editor.
        # That rule collapsed the value box next to the attribute menu.
        self.assertIn('dl.attrs > div', css.decode('utf-8'))

    def test_missing_host_shows_on_the_tape(self):
        before = max([0] + [event['id'] for event in show.events_after(0)])
        status, _, _ = self._request('POST', '/api/once', {
            'target': {'host': ''},
            'cue': {'protocol': 'radius', 'label': 'Wireless', 'method': 'mac'},
        })
        self.assertEqual(status, 202)
        fresh = []
        for _ in range(50):
            fresh = show.events_after(before)
            if fresh:
                break
            time.sleep(0.02)
        self.assertEqual(fresh[-1]['result'], 'error')
        self.assertIn('ClearPass', fresh[-1]['detail'])

    def test_coa_listener_stays_down_without_a_secret(self):
        status, content_type, body = self._request('POST', '/api/coa', {
            'target': {'coaListen': True, 'coaPort': 3799, 'radiusSecret': ''},
        })
        self.assertEqual(status, 200)
        self.assertIn('json', content_type)
        payload = json.loads(body)
        self.assertFalse(payload['coaListening'])
        self.assertEqual(payload['coaSessions'], 0)

    def test_lab_ca_is_returned_and_not_required_to_stay(self):
        status, content_type, body = self._request('POST', '/api/lab-ca', {})
        self.assertEqual(status, 200)
        self.assertIn('json', content_type)
        ca = json.loads(body)
        self.assertIn('BEGIN CERTIFICATE', ca['cert'])
        self.assertIn('PRIVATE KEY', ca['key'])
        status, _, body = self._request('POST', '/api/issue-cert', {
            'caCert': ca['cert'],
            'caKey': ca['key'],
            'commonName': 'zemerick',
            'kind': 'user',
        })
        self.assertEqual(status, 200)
        issued = json.loads(body)
        self.assertIn('BEGIN CERTIFICATE', issued['cert'])
        self.assertIn('CN=zemerick', issued['subject'])
        status, _, body = self._request('POST', '/api/issue-cert', {
            'caCert': ca['cert'],
            'caKey': 'not-a-key',
            'commonName': 'zemerick',
            'kind': 'user',
        })
        self.assertEqual(status, 400)
        self.assertIn('error', json.loads(body))

    def test_capture_downloads_and_clears(self):
        capture.clear()
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        conn.request('GET', '/api/capture.pcap')
        res = conn.getresponse()
        body = res.read()
        disposition = res.getheader('Content-Disposition')
        cache = res.getheader('Cache-Control')
        content_type = res.getheader('Content-Type')
        conn.close()
        self.assertEqual(res.status, 200)
        self.assertIn('pcap', content_type)
        self.assertIn('clearpass-traffic.pcap', disposition)
        self.assertEqual(cache, 'no-store')
        self.assertEqual(body[:4], b'\xd4\xc3\xb2\xa1')
        self.assertEqual(len(body), 24)
        capture.note('192.168.1.54', 44000, '192.168.1.10', 1812, b'\x01\x01\x00\x14' + b'\x22' * 16)
        status, _, raw = self._request('GET', '/api/events?after=0')
        self.assertEqual(status, 200)
        self.assertGreaterEqual(json.loads(raw)['capture'], 1)
        status, _, raw = self._request('POST', '/api/capture/clear', {})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)['capture'], 0)
        status, _, raw = self._request('GET', '/api/capture.pcap')
        self.assertEqual(status, 200)
        self.assertEqual(len(raw), 24)

    def test_play_and_stop_roundtrip(self):
        status, _, body = self._request('POST', '/api/play', {
            'target': {'host': '192.0.2.1', 'radiusSecret': 'lab'},
            'cues': [],
        })
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)['playing'])
        status, _, body = self._request('POST', '/api/stop', {})
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body)['playing'])

    def test_bad_shapes_are_rejected(self):
        status, _, _ = self._request('POST', '/api/once', {'target': [], 'cue': {}})
        self.assertEqual(status, 400)
        status, _, _ = self._request('POST', '/api/play', {'target': {}, 'cues': {}})
        self.assertEqual(status, 400)

    def test_static_path_cannot_leave_the_sheet(self):
        status, _, body = self._request('GET', '/../server.py')
        self.assertEqual(status, 404)
        self.assertNotIn(b'shared secret', body.lower())


if __name__ == '__main__':
    unittest.main()
