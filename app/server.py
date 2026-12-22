"""ClearPass demo runner.

Serves the page, the tape, and the calls that send traffic or mint a lab
certificate. Secrets stay in the request. Certificate files exist only in a
temporary directory and are deleted before the call returns.
"""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import capture
import certs
import show

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / 'static'
PORT = int(__import__('os').environ.get('PORT', '8080'))

TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        # The access log would record nothing useful and can swallow a traceback
        # the demo operator actually needs. Quiet it.
        return

    def _json(self, status: int, payload: dict):
        body = json.dumps(payload).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read(self) -> dict:
        length = int(self.headers.get('Content-Length') or 0)
        if length > 1_000_000:
            raise ValueError('Request is too large.')
        raw = self.rfile.read(length) if length else b'{}'
        data = json.loads(raw.decode('utf-8') or '{}')
        if not isinstance(data, dict):
            raise ValueError('Expected a JSON object.')
        return data

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == '/api/health':
            self._json(200, {'ok': True, **show.status()})
            return
        if parsed.path == '/api/events':
            query = parse_qs(parsed.query)
            try:
                after = int((query.get('after') or ['0'])[0] or 0)
            except ValueError:
                after = 0
            self._json(200, {
                'events': show.events_after(after),
                'capture': capture.count(),
                **show.status(),
            })
            return
        if parsed.path == '/api/capture.pcap':
            body = capture.build()
            self.send_response(200)
            self.send_header('Content-Type', 'application/vnd.tcpdump.pcap')
            self.send_header('Content-Disposition', 'attachment; filename="clearpass-traffic.pcap"')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        rel = 'index.html' if parsed.path == '/' else parsed.path.lstrip('/')
        if not rel or '..' in Path(rel).parts:
            self._json(404, {'error': 'Not found.'})
            return
        path = (STATIC / rel).resolve()
        try:
            path.relative_to(STATIC.resolve())
        except ValueError:
            self._json(404, {'error': 'Not found.'})
            return
        if not path.is_file():
            self._json(404, {'error': 'Not found.'})
            return
        body = path.read_bytes()
        self.send_response(200)
        self.send_header('Content-Type', TYPES.get(path.suffix, 'application/octet-stream'))
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        parsed = urlparse(self.path)
        try:
            data = self._read()
        except (ValueError, json.JSONDecodeError) as err:
            self._json(400, {'error': str(err)})
            return
        if parsed.path == '/api/once':
            target = data.get('target')
            cue = data.get('cue')
            if target is None:
                target = {}
            if cue is None:
                cue = {}
            if not isinstance(target, dict) or not isinstance(cue, dict):
                self._json(400, {'error': 'Expected target and cue objects.'})
                return
            show.send_once(target, cue)
            self._json(202, {'ok': True})
            return
        if parsed.path == '/api/play':
            target = data.get('target')
            cues = data.get('cues')
            if target is None:
                target = {}
            if cues is None:
                cues = []
            if not isinstance(target, dict) or not isinstance(cues, list):
                self._json(400, {'error': 'Expected a target object and a list of cues.'})
                return
            show.play(target, cues)
            self._json(200, {'ok': True, **show.status()})
            return
        if parsed.path == '/api/stop':
            show.stop()
            self._json(200, {'ok': True, **show.status()})
            return
        if parsed.path == '/api/capture/clear':
            capture.clear()
            self._json(200, {'ok': True, 'capture': capture.count()})
            return
        if parsed.path == '/api/coa':
            target = data.get('target')
            if target is None:
                target = {}
            if not isinstance(target, dict):
                self._json(400, {'error': 'Expected a target object.'})
                return
            show.arm(target)
            self._json(200, {'ok': True, **show.status()})
            return
        if parsed.path in ('/api/lab-ca', '/api/issue-cert'):
            try:
                if parsed.path == '/api/lab-ca':
                    payload = certs.generate_ca()
                else:
                    payload = certs.issue_client(
                        data.get('caCert') or '',
                        data.get('caKey') or '',
                        data.get('commonName') or '',
                        data.get('kind') or '',
                    )
            except (ValueError, RuntimeError) as err:
                self._json(400, {'error': str(err)})
                return
            self._json(200, payload)
            return
        self._json(404, {'error': 'Not found.'})


def main():
    server = ThreadingHTTPServer(('0.0.0.0', PORT), Handler)
    print(f'Listening on http://0.0.0.0:{PORT}', flush=True)
    server.serve_forever()


if __name__ == '__main__':
    main()
