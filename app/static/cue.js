/* The page keeps the requests, the RADIUS secret, the TACACS+ key, and
   passwords in localStorage on this browser. */

const STORE = 'cue-show-v1';
const RADIUS_METHODS = ['mac', 'pap', 'chap', 'peap', 'tls', 'teap'];
const TEAP_INNERS = ['mschapv2', 'tls', 'machine-tls-user-mschap', 'machine-tls-user-tls'];

const state = {
  target: {
    host: '',
    timeoutSec: 8,
    radiusSecret: '',
    radiusPort: 1812,
    acctPort: 1813,
    tacacsKey: '',
    tacacsPort: 49,
    coaPort: 3799,
    coaListen: true,
    caPem: '',
    labCaCert: '',
    labCaKey: '',
  },
  cues: [],
  after: 0,
  playing: false,
  offline: false,
};

const tape = [];
const attributeRows = [];
const attributeReady = [];
const ATTRIBUTE_GROUPS = [
  [0, 'IETF'],
  [14823, 'Aruba'],
  [11, 'HPE'],
  [9, 'Cisco'],
  [2636, 'Juniper'],
];

function uid() {
  return 'c' + Math.random().toString(36).slice(2, 8);
}

function el(tag, attrs, children) {
  const node = document.createElement(tag);
  Object.entries(attrs || {}).forEach(([key, value]) => {
    if (value == null || value === false) return;
    if (key === 'class') node.className = value;
    else node.setAttribute(key, value);
  });
  (children || []).forEach((child) => {
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  });
  return node;
}

function radiusCue(over) {
  return Object.assign({
    id: uid(),
    protocol: 'radius',
    enabled: false,
    open: false,
    label: 'RADIUS',
    interval: 8,
    method: 'pap',
    randomMac: false,
    clientMac: '',
    macFormat: 'AA-BB-CC-DD-EE-FF',
    username: '',
    password: '',
    nasIdentifier: 'Instant-AP',
    nasIp: '',
    nasPort: 0,
    nasPortType: 19,
    serviceType: 1,
    framedMtu: 1200,
    ssid: 'Demo-Net',
    apMac: '',
    accounting: false,
    fragmentSize: '',
    inner: 'mschapv2',
    machineName: '',
    userCert: '',
    userKey: '',
    userCertFor: '',
    userCertLab: false,
    machineCert: '',
    machineKey: '',
    machineCertFor: '',
    machineCertLab: false,
    extra: [],
  }, over || {});
}

function tacacsCue(over) {
  return Object.assign({
    id: uid(),
    protocol: 'tacacs',
    enabled: false,
    open: false,
    label: 'Switch admin',
    interval: 20,
    authenMethod: 'ascii',
    username: 'admin',
    password: '',
    privLvl: 15,
    remotePort: 'vty0',
    remAddr: '',
    authenticate: true,
    authorize: true,
    account: true,
    service: 'shell',
    authorArgsText: 'cmd*',
    acctType: 'stop',
    acctArgsText: 'task_id=1\npriv-lvl=15\ncmd=configure terminal <cr>',
  }, over || {});
}

const BEATS = [
  {
    name: 'Wireless MAC',
    make() {
      return radiusCue({
        enabled: true,
        label: 'Wireless MAC-auth',
        method: 'mac',
        randomMac: true,
        nasIdentifier: 'Instant-AP',
        nasPortType: 19,
        ssid: 'Demo-Net',
        interval: 8,
      });
    },
  },
  {
    name: 'Wired MAC',
    make() {
      return radiusCue({
        label: 'Wired MAC-auth',
        method: 'mac',
        randomMac: true,
        nasIdentifier: 'access-switch',
        nasPortType: 15,
        ssid: '',
        interval: 8,
      });
    },
  },
  {
    name: 'PAP',
    make() {
      return radiusCue({ label: 'Employee PAP', method: 'pap', username: 'demo.user' });
    },
  },
  {
    name: 'CHAP',
    make() {
      return radiusCue({ label: 'Employee CHAP', method: 'chap', username: 'demo.user' });
    },
  },
  {
    name: 'PEAP',
    make() {
      return radiusCue({
        label: 'Employee 802.1X',
        method: 'peap',
        username: 'demo.user',
        randomMac: true,
        interval: 12,
      });
    },
  },
  {
    name: 'EAP-TLS',
    make() {
      return radiusCue({
        label: 'Employee EAP-TLS',
        method: 'tls',
        username: 'demo.user',
        randomMac: true,
        interval: 12,
      });
    },
  },
  {
    name: 'TEAP',
    make() {
      return radiusCue({
        label: 'Employee TEAP',
        method: 'teap',
        inner: 'machine-tls-user-mschap',
        username: 'demo.user',
        machineName: 'host/lab-pc',
        randomMac: true,
        interval: 12,
      });
    },
  },
  {
    name: 'Shell login',
    make() {
      return tacacsCue({
        label: 'Switch shell',
        authorArgsText: 'cmd*',
        acctType: 'start',
        acctArgsText: 'task_id=1\npriv-lvl=15',
      });
    },
  },
  {
    name: 'Command',
    make() {
      return tacacsCue({
        label: 'Switch command',
        authorArgsText: 'cmd=show\ncmd-arg=running-config\ncmd-arg=<cr>',
        acctType: 'stop',
        acctArgsText: 'task_id=1\npriv-lvl=15\ncmd=configure terminal <cr>',
      });
    },
  },
];

function starterShow() {
  const pick = (name) => BEATS.find((beat) => beat.name === name).make();
  return [pick('Wireless MAC'), pick('PEAP'), pick('Command')];
}

function revive(saved) {
  const cue = saved.protocol === 'tacacs' ? tacacsCue(saved) : radiusCue(saved);
  cue.id = saved.id || uid();
  cue.open = false;
  if (!Array.isArray(cue.extra)) cue.extra = [];
  if (cue.protocol === 'radius' && !RADIUS_METHODS.includes(cue.method)) cue.method = 'pap';
  if (cue.protocol === 'radius' && !TEAP_INNERS.includes(cue.inner)) cue.inner = 'mschapv2';
  if (cue.protocol === 'tacacs' && cue.authenMethod !== 'pap') cue.authenMethod = 'ascii';
  return cue;
}

function load() {
  state.cues = starterShow();
  try {
    const saved = JSON.parse(localStorage.getItem(STORE) || 'null');
    if (!saved) return;
    ['host', 'timeoutSec', 'radiusSecret', 'radiusPort', 'acctPort', 'tacacsKey', 'tacacsPort', 'coaPort', 'coaListen', 'caPem', 'labCaCert', 'labCaKey'].forEach((key) => {
      if (saved.target && saved.target[key] !== undefined) state.target[key] = saved.target[key];
    });
    if (Array.isArray(saved.cues) && saved.cues.length) state.cues = saved.cues.map(revive);
  } catch (err) {
    state.cues = starterShow();
  }
}

function persist() {
  try {
    const cues = state.cues.map((cue) => Object.assign({}, cue));
    const target = {
      host: state.target.host,
      timeoutSec: state.target.timeoutSec,
      radiusSecret: state.target.radiusSecret,
      radiusPort: state.target.radiusPort,
      acctPort: state.target.acctPort,
      tacacsKey: state.target.tacacsKey,
      tacacsPort: state.target.tacacsPort,
      coaPort: state.target.coaPort,
      coaListen: state.target.coaListen !== false,
      caPem: state.target.caPem,
      labCaCert: state.target.labCaCert,
      labCaKey: state.target.labCaKey,
    };
    localStorage.setItem(STORE, JSON.stringify({ target, cues }));
  } catch (err) {
    /* private mode and a full disk both just skip the memory */
  }
}

function splitPairs(text) {
  return String(text || '').split('\n').map((line) => line.trim()).filter(Boolean);
}

function hexMac(value) {
  return (String(value || '').match(/[0-9a-fA-F]/g) || []).length === 12;
}

function ipv4(value) {
  const parts = String(value || '').split('.');
  return parts.length === 4 && parts.every((part) => /^\d+$/.test(part) && Number(part) <= 255);
}

function targetPayload() {
  return {
    host: String(state.target.host || '').trim(),
    radiusPort: Number(state.target.radiusPort) || 1812,
    acctPort: Number(state.target.acctPort) || 1813,
    tacacsPort: Number(state.target.tacacsPort) || 49,
    coaPort: Number(state.target.coaPort) || 3799,
    coaListen: state.target.coaListen !== false,
    timeoutMs: Math.round((Number(state.target.timeoutSec) || 8) * 1000),
    radiusSecret: state.target.radiusSecret || '',
    tacacsKey: state.target.tacacsKey || '',
    caPem: state.target.caPem || '',
  };
}

function cuePayload(cue) {
  const body = Object.assign({}, cue, {
    interval: Math.max(3, Number(cue.interval) || 6),
  });
  if (cue.protocol === 'tacacs') {
    body.authorArgs = splitPairs(cue.authorArgsText);
    body.acctArgs = splitPairs(cue.acctArgsText);
    body.privLvl = cue.privLvl === '' || cue.privLvl == null ? 15 : Number(cue.privLvl);
  } else {
    body.nasPort = Number(cue.nasPort) || 0;
    body.nasPortType = Number(cue.nasPortType) || 19;
    body.serviceType = Number(cue.serviceType) || 1;
    body.framedMtu = Number(cue.framedMtu) || 1200;
    body.extra = (cue.extra || []).filter((row) => String(row.name || '').trim());
    const fragment = String(cue.fragmentSize || '').trim();
    body.fragmentSize = fragment;
  }
  return body;
}

function needsPassword(cue) {
  if (cue.method === 'mac' || cue.method === 'tls') return false;
  if (cue.method === 'teap') return cue.inner === 'mschapv2' || cue.inner === 'machine-tls-user-mschap';
  return true;
}

function needsUserCert(cue) {
  if (cue.method === 'tls') return true;
  return cue.method === 'teap' && (cue.inner === 'tls' || cue.inner === 'machine-tls-user-tls');
}

function needsMachineCert(cue) {
  return cue.method === 'teap' && (cue.inner === 'machine-tls-user-mschap' || cue.inner === 'machine-tls-user-tls');
}

function eapMethod(cue) {
  return cue.method === 'peap' || cue.method === 'tls' || cue.method === 'teap';
}

function certReady(cert, key) {
  return String(cert || '').trim() && String(key || '').trim();
}

function validate(cues) {
  const target = targetPayload();
  if (!target.host) return 'Type the ClearPass address.';
  for (let i = 0; i < cues.length; i += 1) {
    const cue = cues[i];
    const name = cue.label || (cue.protocol === 'tacacs' ? 'TACACS+' : 'RADIUS');
    if (cue.protocol === 'tacacs') {
      if (!target.tacacsKey) return name + ' needs the TACACS+ key.';
      if (!String(cue.username || '').trim()) return name + ' needs a username.';
      const bad = splitPairs(cue.authorArgsText).concat(splitPairs(cue.acctArgsText))
        .find((line) => !line.includes('=') && !line.includes('*'));
      if (bad) return bad + ' needs = or *.';
    } else {
      if (!target.radiusSecret) return name + ' needs the RADIUS secret.';
      if (cue.method === 'mac') {
        if (!cue.randomMac && !hexMac(cue.clientMac)) {
          return name + ' needs a client MAC, or a new MAC on each send.';
        }
      } else if (!String(cue.username || '').trim()) {
        return name + ' needs a username.';
      }
      if (cue.nasIp && !ipv4(cue.nasIp)) return 'NAS-IP-Address has to be an IPv4 address.';
      if (cue.apMac && !hexMac(cue.apMac)) return 'AP MAC should be 12 hex digits.';
      const missing = (cue.extra || []).find((row) => String(row.name || '').trim() && !String(row.value || '').trim());
      if (missing) return name + ': ' + missing.name + ' needs a value.';
      if (eapMethod(cue) && String(cue.fragmentSize || '').trim()) {
        const size = Number(cue.fragmentSize);
        if (!Number.isInteger(size) || size < 200 || size > 1400) {
          return name + ' EAP fragment size has to be between 200 and 1400.';
        }
      }
      if (needsUserCert(cue)) {
        if (!certReady(cue.userCert, cue.userKey)) return name + ' needs a user certificate.';
        if (cue.userCertLab && cue.userCertFor && cue.userCertFor !== String(cue.username || '').trim()) {
          return name + ' user certificate was issued for ' + cue.userCertFor + '. Issue it again.';
        }
      }
      if (needsMachineCert(cue)) {
        if (!String(cue.machineName || '').trim()) return name + ' needs a machine name.';
        if (!certReady(cue.machineCert, cue.machineKey)) return name + ' needs a machine certificate.';
        if (cue.machineCertLab && cue.machineCertFor && cue.machineCertFor !== String(cue.machineName || '').trim()) {
          return name + ' machine certificate was issued for ' + cue.machineCertFor + '. Issue it again.';
        }
      }
      if (cue.clientMac && !cue.randomMac && cue.method !== 'mac' && !hexMac(cue.clientMac)) {
        return 'Calling-Station-Id should be 12 hex digits, or left blank.';
      }
    }
  }
  return '';
}

function summaryText(cue) {
  if (cue.protocol === 'tacacs') {
    const stages = [
      cue.authenticate ? 'authentication' : '',
      cue.authorize ? 'authorization' : '',
      cue.account ? 'accounting' : '',
    ].filter(Boolean).join(', ');
    const method = cue.authenMethod === 'pap' ? 'PAP' : 'ASCII';
    return 'TACACS+ ' + method + ' · ' + (cue.username || 'no user') + ' · priv ' + cue.privLvl + ' · ' + (stages || 'no stages');
  }
  const methods = {
    mac: 'MAC-auth',
    pap: 'PAP',
    chap: 'CHAP',
    peap: 'PEAP-MSCHAPv2',
    tls: 'EAP-TLS',
    teap: {
      mschapv2: 'TEAP-MSCHAPv2',
      tls: 'TEAP-TLS',
      'machine-tls-user-mschap': 'TEAP machine TLS + user MSCHAPv2',
      'machine-tls-user-tls': 'TEAP machine TLS + user TLS',
    }[cue.inner] || 'TEAP',
  };
  const who = cue.method === 'mac'
    ? (cue.randomMac ? 'new client MAC each send' : (cue.clientMac || 'MAC not set'))
    : (cue.username || 'no user');
  const where = Number(cue.nasPortType) === 15 ? 'Ethernet' : 'wireless';
  const nas = cue.nasIdentifier ? ' · ' + cue.nasIdentifier : '';
  const ssid = cue.ssid && Number(cue.nasPortType) !== 15 ? ' · ' + cue.ssid : '';
  return 'RADIUS ' + (methods[cue.method] || cue.method) + ' · ' + who + ' · ' + where + nas + ssid;
}

function setError(text) {
  document.getElementById('form-error').textContent = text || '';
}

function paintLive() {
  document.body.classList.toggle('on-air', state.playing);
  document.getElementById('live').hidden = !state.playing;
  document.getElementById('play').textContent = state.playing ? 'Update' : 'Play';
}

function paintSummary(cue) {
  const node = document.querySelector('[data-summary="' + CSS.escape(cue.id) + '"]');
  if (node) node.textContent = summaryText(cue);
}

function setCardOpen(cue, card, open) {
  cue.open = open;
  card.classList.toggle('open', open);
  const fold = card.querySelector('.fold');
  if (fold) fold.setAttribute('aria-expanded', open ? 'true' : 'false');
  persist();
}

function select(options, value) {
  const node = el('select');
  options.forEach(([val, label]) => {
    const option = el('option', { value: val }, [label]);
    if (String(val) === String(value)) option.selected = true;
    node.append(option);
  });
  return node;
}

function textInput(value, attrs) {
  const node = el('input', Object.assign({ type: 'text', spellcheck: 'false', autocomplete: 'off' }, attrs || {}));
  node.value = value == null ? '' : value;
  return node;
}

function field(label, control, show) {
  const node = el('label', { class: 'field' }, [el('span', {}, [label]), control]);
  if (show) node.dataset.show = show;
  return node;
}

function watch(input, cue, key, after) {
  const eventName = input.type === 'checkbox' ? 'change' : 'input';
  input.addEventListener(eventName, () => {
    cue[key] = input.type === 'checkbox' ? input.checked : input.value;
    if (after) after();
    paintSummary(cue);
    persist();
    setError('');
  });
}

function paintRadius(card, cue) {
  card.querySelectorAll('[data-show="user"]').forEach((node) => {
    node.hidden = cue.method === 'mac';
  });
  card.querySelectorAll('[data-show="fixed-mac"]').forEach((node) => {
    node.hidden = Boolean(cue.randomMac);
    const caption = node.querySelector('span');
    if (caption) caption.textContent = cue.method === 'mac' ? 'Client MAC' : 'Calling-Station-Id';
  });
  card.querySelectorAll('[data-show="wireless"]').forEach((node) => {
    node.hidden = Number(cue.nasPortType) === 15;
  });
  card.querySelectorAll('[data-show="password"]').forEach((node) => {
    node.hidden = !needsPassword(cue);
  });
  card.querySelectorAll('[data-show="peap"]').forEach((node) => {
    node.hidden = cue.method !== 'peap';
  });
  card.querySelectorAll('[data-show="eap"]').forEach((node) => {
    node.hidden = !eapMethod(cue);
  });
  card.querySelectorAll('[data-show="tls"]').forEach((node) => {
    node.hidden = cue.method !== 'tls';
  });
  card.querySelectorAll('[data-show="teap"]').forEach((node) => {
    node.hidden = cue.method !== 'teap';
  });
  card.querySelectorAll('[data-show="user-cert"]').forEach((node) => {
    node.hidden = !needsUserCert(cue);
  });
  card.querySelectorAll('[data-show="machine-cert"]').forEach((node) => {
    node.hidden = !needsMachineCert(cue);
  });
  paintCertStatus(card, cue);
  const randomLabel = card.querySelector('[data-random-label]');
  if (randomLabel) {
    randomLabel.textContent = cue.method === 'mac'
      ? 'New client MAC on each send. Username, password, and Calling-Station-Id all use it.'
      : 'New Calling-Station-Id on each send.';
  }
}

function certStatus(cue, kind) {
  if (kind === 'machine') {
    if (!certReady(cue.machineCert, cue.machineKey)) return 'No machine certificate yet.';
    if (!cue.machineCertLab) return 'Pasted machine certificate.';
    const issued = cue.machineCertFor || 'the machine';
    if (issued !== String(cue.machineName || '').trim()) return 'Issued for ' + issued + '. The machine name has changed.';
    return 'Issued for ' + issued + '.';
  }
  if (!certReady(cue.userCert, cue.userKey)) return 'No user certificate yet.';
  if (!cue.userCertLab) return 'Pasted user certificate.';
  const issued = cue.userCertFor || 'the user';
  if (issued !== String(cue.username || '').trim()) return 'Issued for ' + issued + '. The username has changed.';
  return 'Issued for ' + issued + '.';
}

function paintCertStatus(card, cue) {
  card.querySelectorAll('[data-cert-status]').forEach((node) => {
    node.textContent = certStatus(cue, node.getAttribute('data-cert-status'));
  });
}

function certFields(cue, kind) {
  const certKey = kind === 'machine' ? 'machineCert' : 'userCert';
  const keyKey = kind === 'machine' ? 'machineKey' : 'userKey';
  const labKey = kind === 'machine' ? 'machineCertLab' : 'userCertLab';
  const forKey = kind === 'machine' ? 'machineCertFor' : 'userCertFor';
  const cert = el('textarea', { rows: '4', spellcheck: 'false', placeholder: 'Certificate PEM' });
  cert.value = cue[certKey] || '';
  const key = el('textarea', { rows: '4', spellcheck: 'false', placeholder: 'Private key PEM' });
  key.value = cue[keyKey] || '';
  const markPasted = () => {
    cue[labKey] = false;
    cue[forKey] = '';
  };
  const refreshStatus = () => {
    const card = cert.closest('article');
    if (card) paintCertStatus(card, cue);
  };
  cert.addEventListener('input', () => {
    cue[certKey] = cert.value;
    markPasted();
    refreshStatus();
    paintSummary(cue);
    persist();
    setError('');
  });
  key.addEventListener('input', () => {
    cue[keyKey] = key.value;
    markPasted();
    refreshStatus();
    persist();
    setError('');
  });
  const issue = el('button', { type: 'button' }, [kind === 'machine' ? 'Issue machine certificate' : 'Issue user certificate']);
  issue.addEventListener('click', () => issueCertificate(cue, kind));
  const block = el('div', { class: 'cert-block', 'data-show': kind === 'machine' ? 'machine-cert' : 'user-cert' }, [
    el('p', { class: 'note', 'data-cert-status': kind }, [certStatus(cue, kind)]),
    el('div', { class: 'cert-actions' }, [issue]),
    el('details', { class: 'more' }, [
      el('summary', {}, ['Paste a certificate instead']),
      field(kind === 'machine' ? 'Machine certificate' : 'User certificate', cert),
      field('Private key', key),
    ]),
  ]);
  return block;
}

async function issueCertificate(cue, kind) {
  if (!String(state.target.labCaCert || '').trim() || !String(state.target.labCaKey || '').trim()) {
    setError('Generate the lab CA first.');
    return;
  }
  const name = String(kind === 'machine' ? cue.machineName : cue.username || '').trim();
  if (!name) {
    setError(kind === 'machine' ? 'Type a machine name first.' : 'Type a username first.');
    return;
  }
  setError('');
  try {
    const data = await post('/api/issue-cert', {
      caCert: state.target.labCaCert,
      caKey: state.target.labCaKey,
      commonName: name,
      kind,
    });
    if (kind === 'machine') {
      cue.machineCert = data.cert;
      cue.machineKey = data.key;
      cue.machineCertFor = name;
      cue.machineCertLab = true;
    } else {
      cue.userCert = data.cert;
      cue.userKey = data.key;
      cue.userCertFor = name;
      cue.userCertLab = true;
    }
    persist();
    renderCues();
  } catch (err) {
    setError(err.message);
  }
}

function radiusBody(cue) {
  const method = select([
    ['mac', 'MAC-auth'],
    ['pap', 'PAP'],
    ['chap', 'CHAP'],
    ['peap', 'PEAP-MSCHAPv2'],
    ['tls', 'EAP-TLS'],
    ['teap', 'TEAP'],
  ], cue.method);
  const inner = select([
    ['mschapv2', 'EAP-MSCHAPv2'],
    ['tls', 'EAP-TLS'],
    ['machine-tls-user-mschap', 'Machine certificate, then user password'],
    ['machine-tls-user-tls', 'Machine certificate, then user certificate'],
  ], cue.inner);
  const format = select([
    ['AA-BB-CC-DD-EE-FF', 'AA-BB-CC-DD-EE-FF'],
    ['aa-bb-cc-dd-ee-ff', 'aa-bb-cc-dd-ee-ff'],
    ['AA:BB:CC:DD:EE:FF', 'AA:BB:CC:DD:EE:FF'],
    ['aa:bb:cc:dd:ee:ff', 'aa:bb:cc:dd:ee:ff'],
    ['AABBCCDDEEFF', 'AABBCCDDEEFF'],
    ['aabbccddeeff', 'aabbccddeeff'],
  ], cue.macFormat);
  const portType = select([['19', 'Wireless-802.11'], ['15', 'Ethernet']], cue.nasPortType);
  const service = select([['1', 'Login'], ['10', 'Call-Check'], ['2', 'Framed']], cue.serviceType);
  const username = textInput(cue.username);
  const password = textInput(cue.password, { type: 'password' });
  const machineName = textInput(cue.machineName, { placeholder: 'host/lab-pc' });
  const clientMac = textInput(cue.clientMac, { placeholder: '64-49-7D-6E-27-1F' });
  const nasId = textInput(cue.nasIdentifier, { placeholder: 'Instant-AP' });
  const nasIp = textInput(cue.nasIp, { placeholder: '192.168.50.22' });
  const ssid = textInput(cue.ssid, { placeholder: 'Demo-Net' });
  const apMac = textInput(cue.apMac, { placeholder: 'F6:84:CA:55:65:3D' });
  const mtu = textInput(cue.framedMtu);
  const fragment = textInput(cue.fragmentSize, { placeholder: 'blank uses the default', inputmode: 'numeric' });
  const nasPort = textInput(cue.nasPort);
  const random = el('input', { type: 'checkbox' });
  random.checked = Boolean(cue.randomMac);
  const accounting = el('input', { type: 'checkbox' });
  accounting.checked = Boolean(cue.accounting);

  const body = el('div', { class: 'body' }, [
    el('div', { class: 'grid' }, [
      field('Method', method),
      field('Inner method', inner, 'teap'),
      field('MAC format', format),
      field('NAS-Port-Type', portType),
      field('Username', username, 'user'),
      field('Password', password, 'password'),
      field('Machine name', machineName, 'machine-cert'),
      field('Client MAC', clientMac, 'fixed-mac'),
      field('NAS-Identifier', nasId),
      field('NAS-IP-Address', nasIp),
      field('SSID', ssid, 'wireless'),
      field('AP MAC', apMac, 'wireless'),
      field('Service-Type', service),
      field('Framed-MTU', mtu),
      field('EAP fragment size', fragment, 'eap'),
      field('NAS-Port', nasPort),
    ]),
    certFields(cue, 'user'),
    certFields(cue, 'machine'),
    attrEditor(cue),
    el('p', { class: 'note', 'data-show': 'peap' }, [
      'Inner method is MS-CHAPv2. The outer identity is this username, so Access Tracker shows it.',
    ]),
    el('p', { class: 'note', 'data-show': 'tls' }, [
      'The client certificate is the authentication. Issue it for this username, or paste one from the real CA.',
    ]),
    el('p', { class: 'note', 'data-show': 'teap' }, [
      'The outer identity is anonymous. ClearPass runs the inner methods in the tunnel and records them as Method-1 and Method-2. A machine certificate is the computer. The username is the user.',
    ]),
    el('div', { class: 'checks' }, [
      el('label', { class: 'check' }, [
        random,
        el('span', { 'data-random-label': '1' }, ['New MAC']),
      ]),
      el('label', { class: 'check' }, [accounting, 'Accounting start after an accept']),
    ]),
    el('p', { class: 'note' }, [
      'Called-Station-Id is the AP MAC with no separators. The SSID is Aruba-Essid-Name, not stuck on the end of Called-Station-Id. Leave NAS-IP-Address empty. Empty is sent as this host. On 802.1X, eapol_test would otherwise tell ClearPass the NAD is 127.0.0.1.',
    ]),
  ]);

  const refresh = () => paintRadius(body.parentNode || body, cue);
  watch(method, cue, 'method', refresh);
  watch(inner, cue, 'inner', refresh);
  watch(machineName, cue, 'machineName', refresh);
  watch(format, cue, 'macFormat');
  watch(portType, cue, 'nasPortType', refresh);
  watch(service, cue, 'serviceType');
  watch(username, cue, 'username', refresh);
  watch(password, cue, 'password');
  watch(clientMac, cue, 'clientMac');
  watch(nasId, cue, 'nasIdentifier');
  watch(nasIp, cue, 'nasIp');
  watch(ssid, cue, 'ssid');
  watch(apMac, cue, 'apMac');
  watch(mtu, cue, 'framedMtu');
  watch(fragment, cue, 'fragmentSize');
  watch(nasPort, cue, 'nasPort');
  watch(random, cue, 'randomMac', refresh);
  watch(accounting, cue, 'accounting');
  body._paint = () => paintRadius(body.parentNode, cue);
  return body;
}

function attributeSelect(selected) {
  const node = el('select');
  node.append(el('option', { value: '' }, ['Select attribute']));
  ATTRIBUTE_GROUPS.forEach(([vendor, label]) => {
    const group = el('optgroup', { label });
    attributeRows.filter((row) => row.vendor === vendor).forEach((row) => {
      const option = el('option', { value: row.name }, [row.name]);
      if (row.name === selected) option.selected = true;
      group.append(option);
    });
    if (group.children.length) node.append(group);
  });
  if (selected && !attributeRows.some((row) => row.name === selected)) {
    const option = el('option', { value: selected }, [selected]);
    option.selected = true;
    node.append(option);
  }
  return node;
}

function attrEditor(cue) {
  if (!Array.isArray(cue.extra)) cue.extra = [];
  const list = el('div', { class: 'attr-list' });
  function draw() {
    list.textContent = '';
    cue.extra.forEach((row, index) => {
      const name = attributeSelect(row.name);
      const value = textInput(row.value, { placeholder: 'value' });
      const remove = el('button', { type: 'button', class: 'quiet' }, ['Remove']);
      name.addEventListener('change', () => { row.name = name.value; persist(); });
      value.addEventListener('input', () => { row.value = value.value; persist(); });
      remove.addEventListener('click', () => {
        cue.extra.splice(index, 1);
        draw();
        persist();
      });
      list.append(el('div', { class: 'attr-row' }, [name, value, remove]));
    });
  }
  attributeReady.push(draw);
  const add = el('button', { type: 'button' }, ['Add attribute']);
  add.addEventListener('click', () => {
    cue.extra.push({ name: '', value: '' });
    draw();
    persist();
  });
  draw();
  return el('div', { class: 'extra-attrs' }, [
    el('p', { class: 'note' }, [
      'Extra RADIUS attributes, on top of the fields above. IETF, Aruba, HPE, Cisco, and Juniper names are in the list.',
    ]),
    list,
    add,
  ]);
}

function applyPreset(cue, card, preset) {
  if (preset === 'shell') {
    cue.authorArgsText = 'cmd*';
    cue.acctType = 'start';
    cue.acctArgsText = 'task_id=1\npriv-lvl=15';
  } else {
    cue.authorArgsText = 'cmd=show\ncmd-arg=running-config\ncmd-arg=<cr>';
    cue.acctType = 'stop';
    cue.acctArgsText = 'task_id=1\npriv-lvl=15\ncmd=configure terminal <cr>';
  }
  card.querySelector('[data-key="authorArgsText"]').value = cue.authorArgsText;
  card.querySelector('[data-key="acctArgsText"]').value = cue.acctArgsText;
  card.querySelector('[data-key="acctType"]').value = cue.acctType;
  paintSummary(cue);
  persist();
}

function tacacsBody(cue) {
  const method = select([['ascii', 'ASCII'], ['pap', 'PAP']], cue.authenMethod);
  const username = textInput(cue.username);
  const password = textInput(cue.password, { type: 'password' });
  const priv = textInput(cue.privLvl);
  const remotePort = textInput(cue.remotePort, { placeholder: 'vty0' });
  const remAddr = textInput(cue.remAddr, { placeholder: 'optional' });
  const acctType = select([['stop', 'Stop'], ['start', 'Start'], ['watchdog', 'Watchdog']], cue.acctType);
  acctType.dataset.key = 'acctType';
  const author = el('textarea', { rows: '4', spellcheck: 'false', 'data-key': 'authorArgsText' });
  author.value = cue.authorArgsText;
  const acct = el('textarea', { rows: '4', spellcheck: 'false', 'data-key': 'acctArgsText' });
  acct.value = cue.acctArgsText;
  const authenticate = el('input', { type: 'checkbox' });
  authenticate.checked = cue.authenticate !== false;
  const authorize = el('input', { type: 'checkbox' });
  authorize.checked = Boolean(cue.authorize);
  const account = el('input', { type: 'checkbox' });
  account.checked = Boolean(cue.account);

  const shell = el('button', { type: 'button' }, ['Shell login']);
  const command = el('button', { type: 'button' }, ['Command']);

  const body = el('div', { class: 'body' }, [
    el('div', { class: 'grid' }, [
      field('Method', method),
      field('Username', username),
      field('Password', password),
      field('Privilege', priv),
      field('Client port', remotePort),
      field('Remote address', remAddr),
    ]),
    el('div', { class: 'checks' }, [
      el('label', { class: 'check' }, [authenticate, 'Authentication']),
      el('label', { class: 'check' }, [authorize, 'Authorization']),
      el('label', { class: 'check' }, [account, 'Accounting']),
    ]),
    el('div', { class: 'presets' }, [shell, command]),
    field('Authorization arguments', author),
    field('Accounting record', acctType),
    field('Accounting arguments', acct),
    el('p', { class: 'note' }, [
      'Each stage opens its own connection, the way an AOS-CX switch does. service=shell is added when you leave it out. Shell login is cmd*. A command is cmd= and cmd-arg=.',
    ]),
  ]);

  watch(method, cue, 'authenMethod');
  watch(username, cue, 'username');
  watch(password, cue, 'password');
  watch(priv, cue, 'privLvl');
  watch(remotePort, cue, 'remotePort');
  watch(remAddr, cue, 'remAddr');
  watch(acctType, cue, 'acctType');
  watch(author, cue, 'authorArgsText');
  watch(acct, cue, 'acctArgsText');
  watch(authenticate, cue, 'authenticate');
  watch(authorize, cue, 'authorize');
  watch(account, cue, 'account');
  shell.addEventListener('click', () => applyPreset(cue, body, 'shell'));
  command.addEventListener('click', () => applyPreset(cue, body, 'command'));
  return body;
}

function renderCues() {
  attributeReady.length = 0;
  const root = document.getElementById('cues');
  root.textContent = '';
  state.cues.forEach((cue, index) => {
    const name = textInput(cue.label, { class: 'beat-name' });
    const interval = textInput(cue.interval, { inputmode: 'numeric' });
    const enabled = el('input', { type: 'checkbox', title: 'Include while running' });
    enabled.checked = Boolean(cue.enabled);
    const send = el('button', { type: 'button' }, ['Send']);
    const up = el('button', { type: 'button', class: 'quiet' }, ['Up']);
    const down = el('button', { type: 'button', class: 'quiet' }, ['Down']);
    const remove = el('button', { type: 'button', class: 'quiet' }, ['Remove']);
    up.disabled = index === 0;
    down.disabled = index === state.cues.length - 1;
    const fold = el('button', {
      type: 'button',
      class: 'fold',
      'aria-expanded': cue.open ? 'true' : 'false',
    }, [
      el('span', { class: 'chevron', 'aria-hidden': 'true' }),
      el('span', { class: 'summary', 'data-summary': cue.id }, [summaryText(cue)]),
    ]);

    const card = el('article', { class: cue.open ? 'card open' : 'card' }, [
      el('div', { class: 'card-head' }, [
        el('span', { class: 'index' }, [String(index + 1)]),
        enabled,
        name,
        el('label', { class: 'every' }, ['every', interval, 's']),
        send,
        up,
        down,
        remove,
      ]),
      fold,
    ]);
    const body = cue.protocol === 'tacacs' ? tacacsBody(cue) : radiusBody(cue);
    card.append(body);
    if (body._paint) body._paint();

    watch(name, cue, 'label');
    watch(interval, cue, 'interval');
    watch(enabled, cue, 'enabled');
    interval.addEventListener('blur', () => {
      const next = Math.max(3, Number(interval.value) || 3);
      cue.interval = next;
      interval.value = next;
      persist();
    });
    send.addEventListener('click', () => sendCue(cue));
    fold.addEventListener('click', () => setCardOpen(cue, card, !cue.open));
    up.addEventListener('click', () => moveCue(index, -1));
    down.addEventListener('click', () => moveCue(index, 1));
    remove.addEventListener('click', () => {
      state.cues.splice(index, 1);
      persist();
      renderCues();
    });
    root.append(card);
  });
  if (!state.cues.length) {
    root.append(el('p', { class: 'empty' }, ['No requests yet. Add a request above.']));
  }
}

function moveCue(index, step) {
  const next = index + step;
  if (next < 0 || next >= state.cues.length) return;
  const [cue] = state.cues.splice(index, 1);
  state.cues.splice(next, 0, cue);
  persist();
  renderCues();
}

function addBeat(make) {
  const cue = make();
  cue.open = true;
  state.cues.push(cue);
  persist();
  renderCues();
  const cards = document.querySelectorAll('.card');
  const last = cards[cards.length - 1];
  if (last) last.scrollIntoView({ block: 'nearest' });
}

async function post(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'The server refused that.');
  return data;
}

async function sendCue(cue) {
  const problem = validate([cue]);
  if (problem) {
    setError(problem);
    return;
  }
  setError('');
  try {
    await post('/api/once', { target: targetPayload(), cue: cuePayload(cue) });
  } catch (err) {
    setError(err.message);
    return;
  }
  const summary = document.querySelector('[data-summary="' + CSS.escape(cue.id) + '"]');
  const card = summary && summary.closest('article');
  if (!card) return;
  setCardOpen(cue, card, false);
  card.scrollIntoView({ block: 'start' });
}

async function onPlay() {
  const enabled = state.cues.filter((cue) => cue.enabled);
  if (!enabled.length) {
    setError('Tick at least one beat.');
    return;
  }
  const problem = validate(enabled);
  if (problem) {
    setError(problem);
    return;
  }
  setError('');
  try {
    const data = await post('/api/play', {
      target: targetPayload(),
      cues: state.cues.map(cuePayload),
    });
    state.playing = Boolean(data.playing);
    paintLive();
  } catch (err) {
    setError(err.message);
  }
}

async function onStop() {
  setError('');
  try {
    const data = await post('/api/stop', {});
    state.playing = Boolean(data.playing);
    paintLive();
  } catch (err) {
    setError(err.message);
  }
}

function clock(event) {
  if (!event.epoch) return event.at || '';
  const date = new Date(event.epoch);
  return date.toLocaleTimeString([], { hour12: false });
}

function verdict(result) {
  if (result === 'accept') return 'Accept';
  if (result === 'reject') return 'Reject';
  if (result === 'challenge') return 'Challenge';
  if (result === 'error') return 'Error';
  return result || '';
}

function attributeList(attributes) {
  const list = el('dl', { class: 'attrs' });
  (attributes || []).forEach((attr) => {
    list.append(el('div', {}, [
      el('dt', {}, [attr.name || '']),
      el('dd', {}, [attr.value == null ? '' : String(attr.value)]),
    ]));
  });
  return list;
}

function packetFold(title, packets) {
  const fold = el('details', { class: 'fold', open: '' });
  fold.append(el('summary', {}, [title]));
  packets.forEach((packet) => {
    if (packet.label) fold.append(el('p', { class: 'fold-label' }, [packet.label]));
    fold.append(attributeList(packet.attributes));
  });
  const keep = (ev) => ev.stopPropagation();
  fold.addEventListener('click', keep);
  fold.addEventListener('keydown', keep);
  return fold;
}

function renderHit(event) {
  const sent = Array.isArray(event.sent) ? event.sent : [];
  const received = Array.isArray(event.received) ? event.received : [];
  const legacy = !sent.length && !received.length && Array.isArray(event.attributes) ? event.attributes : [];
  const detail = [event.username, event.detail].filter(Boolean).join(' · ');
  const row = el('div', { class: 'hit hit-' + (event.result || '') }, [
    el('span', { class: 'when' }, [clock(event)]),
    el('span', { class: 'verdict' }, [verdict(event.result)]),
    el('span', { class: 'what' }, [event.cue || '']),
  ]);
  if (!sent.length && !received.length && !legacy.length && !detail) return row;
  row.classList.add('expandable');
  row.tabIndex = 0;
  const panel = el('div', { class: 'reply' });
  if (detail) panel.append(el('p', { class: 'hit-detail' }, [detail]));
  if (sent.length) panel.append(packetFold('Sent', sent));
  if (received.length) panel.append(packetFold('Received', received));
  else if (legacy.length) panel.append(packetFold('Received', [{ label: '', attributes: legacy }]));
  row.append(panel);
  const toggle = () => row.classList.toggle('open');
  row.addEventListener('click', toggle);
  row.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Enter' && ev.key !== ' ') return;
    ev.preventDefault();
    toggle();
  });
  return row;
}

function paintCapture(count) {
  const n = Number(count) || 0;
  const download = document.getElementById('capture-download');
  const clear = document.getElementById('capture-clear');
  download.disabled = n === 0;
  clear.disabled = n === 0;
  download.textContent = n === 0 ? 'Download capture' : 'Download capture (' + n + ')';
}

function paintCounts() {
  const counts = { accept: 0, reject: 0, error: 0, challenge: 0 };
  tape.forEach((event) => {
    if (counts[event.result] !== undefined) counts[event.result] += 1;
  });
  const bits = [];
  if (counts.accept) bits.push(counts.accept + (counts.accept === 1 ? ' accept' : ' accepts'));
  if (counts.reject) bits.push(counts.reject + (counts.reject === 1 ? ' reject' : ' rejects'));
  if (counts.challenge) bits.push(counts.challenge + (counts.challenge === 1 ? ' challenge' : ' challenges'));
  if (counts.error) bits.push(counts.error + (counts.error === 1 ? ' error' : ' errors'));
  document.getElementById('tally').textContent = bits.join(', ');
}

function appendEvents(events) {
  const box = document.getElementById('tape');
  const follow = box.scrollHeight - box.scrollTop - box.clientHeight < 48;
  const empty = document.getElementById('tape-empty');
  if (empty) empty.remove();
  events.forEach((event) => {
    tape.push(event);
    state.after = event.id;
    box.append(renderHit(event));
  });
  while (tape.length > 200) {
    tape.shift();
    if (box.firstChild) box.firstChild.remove();
  }
  if (follow) box.scrollTop = box.scrollHeight;
  paintCounts();
}

let polling = false;

async function poll() {
  if (polling) return;
  polling = true;
  try {
    const res = await fetch('/api/events?after=' + state.after);
    if (!res.ok) throw new Error('status');
    const data = await res.json();
    if (state.offline) {
      state.offline = false;
      setError('');
    }
    state.playing = Boolean(data.playing);
    paintLive();
    if (typeof data.capture === 'number') paintCapture(data.capture);
    if (data.events && data.events.length) appendEvents(data.events);
  } catch (err) {
    if (!state.offline) {
      state.offline = true;
      setError('This page cannot reach the generator.');
    }
  } finally {
    polling = false;
  }
}

let coaTimer = null;

function scheduleCoa() {
  clearTimeout(coaTimer);
  coaTimer = setTimeout(armCoa, 300);
}

async function armCoa() {
  try {
    await post('/api/coa', { target: targetPayload() });
  } catch (err) {
    if (!state.offline) setError(err.message);
  }
}

function bindTarget() {
  const fields = ['host', 'timeoutSec', 'radiusSecret', 'radiusPort', 'acctPort', 'tacacsKey', 'tacacsPort', 'coaPort', 'caPem'];
  fields.forEach((key) => {
    const node = document.getElementById(key);
    node.value = state.target[key] == null ? '' : state.target[key];
    node.addEventListener('input', () => {
      state.target[key] = node.value;
      setError('');
      persist();
      if (key === 'radiusSecret' || key === 'coaPort') scheduleCoa();
    });
  });
  const listen = document.getElementById('coaListen');
  listen.checked = state.target.coaListen !== false;
  listen.addEventListener('change', () => {
    state.target.coaListen = listen.checked;
    persist();
    scheduleCoa();
  });
}

function loadAttributeNames() {
  fetch('/attributes.json').then((res) => res.json()).then((rows) => {
    attributeRows.splice(0, attributeRows.length, ...rows);
    attributeReady.forEach((draw) => draw());
  }).catch(() => {});
}

function bindAdd() {
  const menu = document.getElementById('add-menu');
  menu.append(el('span', { class: 'tally' }, ['Add a request']));
  BEATS.forEach((beat) => {
    const button = el('button', { type: 'button' }, [beat.name]);
    button.addEventListener('click', () => addBeat(beat.make));
    menu.append(button);
  });
}

function paintLabCa() {
  const ready = Boolean(String(state.target.labCaCert || '').trim() && String(state.target.labCaKey || '').trim());
  const status = document.getElementById('lab-ca-status');
  status.textContent = ready
    ? 'Lab CA is saved in this browser. Download it and add it to the ClearPass Trust List with Usage set to EAP.'
    : 'No lab CA in this browser.';
  document.getElementById('lab-ca-generate').textContent = ready ? 'Replace lab CA' : 'Generate lab CA';
  document.getElementById('lab-ca-download').disabled = !ready;
  document.getElementById('lab-ca-clear').disabled = !ready;
}

function clearIssuedCerts() {
  state.cues.forEach((cue) => {
    if (cue.userCertLab) {
      cue.userCert = '';
      cue.userKey = '';
      cue.userCertFor = '';
      cue.userCertLab = false;
    }
    if (cue.machineCertLab) {
      cue.machineCert = '';
      cue.machineKey = '';
      cue.machineCertFor = '';
      cue.machineCertLab = false;
    }
  });
}

function bindLabCa() {
  paintLabCa();
  document.getElementById('lab-ca-generate').addEventListener('click', async () => {
    const ready = Boolean(String(state.target.labCaCert || '').trim());
    if (ready && !window.confirm('Replace the lab CA in this browser? Certificates it already issued on these requests will be removed.')) return;
    setError('');
    try {
      const data = await post('/api/lab-ca', {});
      state.target.labCaCert = data.cert || '';
      state.target.labCaKey = data.key || '';
      clearIssuedCerts();
      persist();
      paintLabCa();
      renderCues();
    } catch (err) {
      setError(err.message);
    }
  });
  document.getElementById('lab-ca-download').addEventListener('click', () => {
    const blob = new Blob([state.target.labCaCert || ''], { type: 'application/x-pem-file' });
    const url = URL.createObjectURL(blob);
    const link = el('a', { href: url, download: 'lab-ca.crt' });
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  });
  document.getElementById('lab-ca-clear').addEventListener('click', () => {
    if (!window.confirm('Remove the lab CA and the certificates it issued from this browser? ClearPass keeps trusting the CA until you delete it from the Trust List.')) return;
    state.target.labCaCert = '';
    state.target.labCaKey = '';
    clearIssuedCerts();
    persist();
    paintLabCa();
    renderCues();
    setError('');
  });
}

load();
bindTarget();
scheduleCoa();
bindLabCa();
loadAttributeNames();
bindAdd();
renderCues();
document.getElementById('play').addEventListener('click', onPlay);
document.getElementById('stop').addEventListener('click', onStop);
document.getElementById('capture-download').addEventListener('click', () => {
  const link = el('a', { href: '/api/capture.pcap?t=' + Date.now(), download: 'clearpass-traffic.pcap' });
  document.body.append(link);
  link.click();
  link.remove();
});
document.getElementById('capture-clear').addEventListener('click', async () => {
  try {
    const data = await post('/api/capture/clear', {});
    paintCapture(data.capture || 0);
  } catch (err) {
    setError(err.message);
  }
});
poll();
setInterval(poll, 1000);
