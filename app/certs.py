"""Lab CA and client certificates.

The page asks for these, stores the PEMs in the browser, and sends them back
on the next authentication. Nothing is kept in the container.
"""

import os
import re
import shutil
import subprocess
import tempfile

OPENSSL = os.environ.get('OPENSSL') or shutil.which('openssl') or 'openssl'

_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9@._$/\- ]{0,127}$')
_DNS = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$')


def _openssl(args: list[str], directory: str) -> str:
    if not os.path.isfile(OPENSSL) and shutil.which(OPENSSL) is None:
        raise RuntimeError('openssl is not in this container, so a lab certificate cannot be created.')
    try:
        proc = subprocess.run(
            [OPENSSL, *args],
            cwd=directory,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired as err:
        raise RuntimeError('openssl took too long.') from err
    if proc.returncode != 0:
        tail = [line.strip() for line in (proc.stderr or '').splitlines() if line.strip()]
        detail = tail[-1] if tail else f'openssl exited {proc.returncode}'
        raise RuntimeError(detail)
    return proc.stdout or ''


def _pem(text: str, kinds: tuple[str, ...], label: str) -> str:
    body = (text or '').strip()
    if not any(f'-----BEGIN {kind}-----' in body and f'-----END {kind}-----' in body for kind in kinds):
        raise ValueError(f'{label} has to be a PEM block.')
    return body + '\n'


def _write(directory: str, name: str, text: str) -> str:
    path = os.path.join(directory, name)
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(text)
    return path


def _read(path: str) -> str:
    with open(path, encoding='utf-8') as handle:
        return handle.read().strip() + '\n'


def _check_name(common_name: str) -> str:
    name = (common_name or '').strip()
    if not _NAME.fullmatch(name):
        raise ValueError('Use a username or machine name made of letters, digits, and @ . _ $ / -.')
    return name


def _cnf(value: str) -> str:
    # OpenSSL treats $ as the start of a variable, which breaks a machine name like HOST$.
    return value.replace('$', r'\$')


def _san(kind: str, name: str) -> str:
    parts = [f'otherName:1.3.6.1.4.1.311.20.2.3;UTF8:{_cnf(name)}']
    if kind == 'user' and '@' in name:
        parts.append('email:' + _cnf(name))
    if kind == 'machine':
        dns = name.split('/', 1)[1] if name.startswith('host/') else name
        if _DNS.fullmatch(dns):
            parts.append(f'DNS:{dns}')
    return ','.join(parts)


def _subject(directory: str, cert_path: str) -> str:
    output = _openssl(['x509', '-in', cert_path, '-noout', '-subject', '-nameopt', 'RFC2253'], directory)
    line = output.strip().splitlines()[-1]
    return line.split('=', 1)[1].strip() if line.startswith('subject=') else line.strip()


def generate_ca() -> dict:
    """One trust anchor. ClearPass imports the certificate, not the key."""
    with tempfile.TemporaryDirectory(prefix='cue-ca-') as directory:
        _write(directory, 'ca.cnf', """[req]
distinguished_name=dn
x509_extensions=ext
prompt=no
[dn]
CN=ClearPass Traffic Generator Lab CA
[ext]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
""")
        _openssl([
            'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '3650',
            '-config', 'ca.cnf',
        ], directory)
        return {
            'cert': _read(os.path.join(directory, 'ca.pem')),
            'key': _read(os.path.join(directory, 'ca.key')),
            'subject': _subject(directory, 'ca.pem'),
        }


def issue_client(ca_cert: str, ca_key: str, common_name: str, kind: str) -> dict:
    """Sign a client certificate. kind is user or machine."""
    if kind not in ('user', 'machine'):
        raise ValueError('Certificate kind has to be user or machine.')
    name = _check_name(common_name)
    certificate = _pem(ca_cert, ('CERTIFICATE',), 'Lab CA')
    key = _pem(ca_key, ('PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY'), 'Lab CA key')
    with tempfile.TemporaryDirectory(prefix='cue-cert-') as directory:
        _write(directory, 'ca.pem', certificate)
        _write(directory, 'ca.key', key)
        _write(directory, 'client.cnf', '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN="' + _cnf(name) + '"\n')
        _write(directory, 'client.ext', '\n'.join([
            'basicConstraints=CA:FALSE',
            'keyUsage=digitalSignature,keyEncipherment',
            'extendedKeyUsage=clientAuth',
            'subjectAltName=' + _san(kind, name),
            '',
        ]))
        _openssl([
            'req', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', 'client.key', '-out', 'client.csr',
            '-config', 'client.cnf',
        ], directory)
        _openssl([
            'x509', '-req', '-in', 'client.csr',
            '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial',
            '-out', 'client.pem', '-days', '825',
            '-extfile', 'client.ext',
        ], directory)
        return {
            'cert': _read(os.path.join(directory, 'client.pem')),
            'key': _read(os.path.join(directory, 'client.key')),
            'subject': _subject(directory, 'client.pem'),
            'kind': kind,
        }
