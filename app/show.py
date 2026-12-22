"""The running demo.

Play holds the script as it was when Play was pressed and sends each enabled
cue on its own interval. Send once uses the form at that moment, so a single
authentication can be dropped into a live Access Tracker without stopping the
show.
"""

import threading
import time
from datetime import datetime, timezone

import coa
import radius_client
import tacacs_client
import peap

_lock = threading.Lock()
_playing = False
_events = []
_next_id = 1
_inflight = set()
_cues = []
_target = {}
_due = {}
_thread = None


def _stamp() -> str:
    return datetime.now(timezone.utc).astimezone().strftime('%H:%M:%S')


def _emit(protocol: str, label: str, result: str, username: str, detail: str, attributes=None, sent=None, received=None) -> dict:
    global _next_id
    with _lock:
        event = {
            'id': _next_id,
            'at': _stamp(),
            'epoch': int(time.time() * 1000),
            'protocol': protocol,
            'cue': label,
            'result': result,
            'username': username,
            'detail': detail,
        }
        if attributes:
            event['attributes'] = attributes
        if sent:
            event['sent'] = sent
        if received:
            event['received'] = received
        _next_id += 1
        _events.append(event)
        del _events[:-200]
        return event


def events_after(after: int) -> list:
    with _lock:
        return [event for event in _events if event['id'] > after]


def _coa_event(event: dict):
    _emit(
        'CoA',
        event.get('label') or 'CoA',
        event.get('result') or 'error',
        event.get('username') or '',
        event.get('detail') or '',
        event.get('attributes') or None,
        event.get('sent') or None,
        event.get('received') or None,
    )


def arm(target: dict):
    """Point the CoA listener at the RADIUS secret currently on the sheet."""
    if not isinstance(target, dict):
        target = {}
    enabled = target.get('coaListen', True)
    if isinstance(enabled, str):
        enabled = enabled.strip().lower() not in ('', '0', 'false', 'no')
    try:
        port = int(target.get('coaPort') or 3799)
    except (TypeError, ValueError):
        port = 0
    coa.configure(target.get('radiusSecret') or '', port, bool(enabled), _coa_event)


def _extra(cue: dict, name: str) -> str:
    want = name.casefold()
    for row in cue.get('extra') or []:
        if isinstance(row, dict) and str(row.get('name') or '').strip().casefold() == want:
            return str(row.get('value') or '').strip()
    return ''


def _remember_radius(cue: dict, outcome: dict):
    if outcome.get('result') != 'accept':
        return
    who = outcome.get('identity') or {}
    summary = outcome.get('summary') or {}
    klass = summary.get('class') or b''
    coa.remember({
        'label': cue.get('label') or 'RADIUS',
        'username': who.get('username') or outcome.get('username') or '',
        'calling': who.get('calling') or '',
        'called': who.get('called') or '',
        'nas_ip': (cue.get('nasIp') or '').strip(),
        'nas_identifier': (cue.get('nasIdentifier') or '').strip(),
        'nas_port': cue.get('nasPort') if cue.get('nasPort') is not None else 0,
        'acct_session_id': outcome.get('acctSessionId') or '',
        'framed_ip': _extra(cue, 'Framed-IP-Address'),
        'class': klass.hex() if isinstance(klass, (bytes, bytearray)) else '',
    })


def status() -> dict:
    with _lock:
        snapshot = {'playing': _playing, 'inflight': len(_inflight)}
    listener = coa.status()
    snapshot['coaListening'] = listener['listening']
    snapshot['coaPort'] = listener['port']
    snapshot['coaPorts'] = listener.get('ports') or []
    snapshot['coaSessions'] = listener['sessions']
    return snapshot


def _radius(target: dict, cue: dict) -> dict:
    if cue.get('method') in ('peap', 'tls', 'teap'):
        return peap.authenticate(target, cue)
    return radius_client.authenticate(target, cue)


def _finish_radius(cue: dict, outcome: dict):
    result = outcome['result']
    if result == 'accept':
        shown = 'accept'
    elif result == 'reject':
        shown = 'reject'
    elif result == 'challenge':
        shown = 'challenge'
    else:
        shown = result
    _emit(
        'RADIUS',
        cue.get('label') or 'RADIUS',
        shown,
        outcome.get('username') or '',
        outcome.get('detail') or '',
        outcome.get('attributes') or None,
        outcome.get('sent') or None,
        outcome.get('received') or None,
    )
    _remember_radius(cue, outcome)


def _finish_tacacs(cue: dict, stages: list):
    for stage in stages:
        _emit(
            'TACACS+',
            f"{cue.get('label') or 'TACACS+'} · {stage['stage']}",
            'accept' if stage['result'] == 'pass' else 'reject',
            stage.get('username') or '',
            stage.get('detail') or '',
        )


def execute(target: dict, cue: dict):
    try:
        if not (target.get('host') or '').strip():
            raise RuntimeError('ClearPass address is empty.')
        if cue.get('protocol') == 'tacacs':
            _finish_tacacs(cue, tacacs_client.run(target, cue))
        else:
            _finish_radius(cue, _radius(target, cue))
    except Exception as err:
        protocol = 'TACACS+' if cue.get('protocol') == 'tacacs' else 'RADIUS'
        _emit(protocol, cue.get('label') or protocol, 'error', '', str(err))


def send_once(target: dict, cue: dict):
    arm(target if isinstance(target, dict) else {})
    threading.Thread(target=execute, args=(target, cue), daemon=True).start()


def _loop():
    global _playing
    while True:
        with _lock:
            if not _playing:
                return
            now = time.monotonic()
            due = []
            for cue in _cues:
                cue_id = cue.get('id')
                if not cue.get('enabled'):
                    continue
                if cue_id in _inflight:
                    continue
                when = _due.get(cue_id, now)
                if when <= now:
                    due.append(cue)
                    _inflight.add(cue_id)
                    _due[cue_id] = now + max(3, float(cue.get('interval') or 6))
            target = dict(_target)
        for cue in due:
            threading.Thread(target=_run_and_release, args=(target, cue), daemon=True).start()
        time.sleep(0.25)


def _run_and_release(target: dict, cue: dict):
    try:
        execute(target, cue)
    finally:
        with _lock:
            _inflight.discard(cue.get('id'))


def play(target: dict, cues: list):
    global _playing, _thread, _target, _cues, _due
    arm(target if isinstance(target, dict) else {})
    with _lock:
        _target = target if isinstance(target, dict) else {}
        _cues = [cue for cue in cues if isinstance(cue, dict)]
        _playing = True
        now = time.monotonic()
        _due = {}
        stagger = 0.0
        for cue in cues:
            if cue.get('enabled'):
                _due[cue.get('id')] = now + stagger
                stagger += 1.2
        if _thread is None or not _thread.is_alive():
            _thread = threading.Thread(target=_loop, daemon=True)
            _thread.start()


def stop():
    global _playing
    with _lock:
        _playing = False
