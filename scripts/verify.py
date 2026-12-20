#!/usr/bin/env python3
"""Isolated HTTP/WebSocket regression suite, using synthetic logs and credentials."""
import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
# Public low-cost fixture, never a deployment credential.
FIXTURE_HASH = '$2a$04$pPbeQD5c.0NqI.bJBFTUw.Ch9XANi0zwwV3pbiv6KTDZKGsqhKAjm'


def request(port, method, path, body=None, cookie=None, origin=True, extra=None):
    headers = {'Origin': f'http://127.0.0.1:{port}'} if origin else {}
    if cookie:
        headers['Cookie'] = cookie
    if body is not None:
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
        body = urlencode(body) if isinstance(body, dict) else body
    headers.update(extra or {})
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
    connection.request(method, path, body, headers)
    response = connection.getresponse()
    raw_headers = response.getheaders()
    header_map = {}
    for k, v in raw_headers:
        header_map[k] = f'{header_map[k]}, {v}' if k in header_map and k.lower() == 'set-cookie' else v
    result = response.status, header_map, response.read()
    connection.close()
    return result


def open_socket(port, cookie):
    connection = socket.create_connection(('127.0.0.1', port), timeout=10)
    key = base64.b64encode(os.urandom(16)).decode()
    connection.sendall((f'GET /live HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nCookie: {cookie}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n').encode())
    reader = connection.makefile('rb')
    status = reader.readline()
    assert b'101' in status, status
    while reader.readline() != b'\r\n':
        pass
    return connection, reader


def frame(reader):
    header = reader.read(2)
    assert len(header) == 2, 'Socket closed without expected frame'
    opcode, size = header[0] & 15, header[1] & 127
    if size == 126:
        size = struct.unpack('!H', reader.read(2))[0]
    elif size == 127:
        size = struct.unpack('!Q', reader.read(8))[0]
    return opcode, reader.read(size)


def checks(port, log_path):
    assert request(port, 'GET', '/health')[2] == b'{"status":"ok"}'
    assert request(port, 'GET', '/api/overview')[0] == 401
    assert request(port, 'GET', '/incidents.js')[0] == 200
    # Public landing page and synthetic demo are indexable and expose zero private APIs.
    land_status, land_headers, land_body = request(port, 'GET', '/')
    assert land_status == 200 and 'index, follow' in land_headers.get('X-Robots-Tag', '')
    assert 'no-transform' in land_headers.get('Cache-Control', '')
    assert b'Launch Interactive Demo' in land_body and b'/api/' not in land_body
    demo_status, demo_headers, demo_body = request(port, 'GET', '/demo')
    assert demo_status == 200 and 'index, follow' in demo_headers.get('X-Robots-Tag', '')
    assert b'Synthetic Sandbox' in demo_body and b'/api/' not in demo_body
    assert request(port, 'GET', '/sitemap.xml')[0] == 200
    assert b'/demo' in request(port, 'GET', '/robots.txt')[2]
    assert request(port, 'GET', '/og-image.svg')[0] == 200
    assert request(port, 'GET', '/health/private')[0] == 302
    assert request(port, 'HEAD', '/api/report')[0] == 401
    assert request(port, 'GET', '/login-extra')[0] == 302
    assert request(port, 'POST', '/login', {'username': 'fixture', 'password': 'fixture-password-only'}, origin=False)[0] == 403
    upgrade = {'Connection': 'Upgrade', 'Upgrade': 'websocket', 'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ=='}
    assert request(port, 'GET', '/live', extra=upgrade)[0] == 401
    assert request(port, 'GET', '/live', origin=False, extra=upgrade)[0] == 403
    status, headers, _ = request(port, 'POST', '/login', {'username': 'fixture', 'password': 'fixture-password-only'})
    assert status == 302, status
    cookie_header = headers.get('Set-Cookie', '')
    assert all(value in cookie_header for value in ['__Host-crystal=', 'Secure', 'HttpOnly', 'SameSite=Strict', 'path=/'])
    cookie = cookie_header.split(';')[0]
    status, headers, body = request(port, 'GET', '/', cookie=cookie)
    assert status == 200
    assert 'no-store' in headers['Cache-Control'] and 'no-transform' in headers['Cache-Control']
    assert 'noindex' in headers.get('X-Robots-Tag', '')
    assert "script-src 'self';" in headers['Content-Security-Policy']
    assert "style-src 'self';" in headers['Content-Security-Policy']
    assert 'unsafe-inline' not in headers['Content-Security-Policy']
    assert headers.get('Cross-Origin-Opener-Policy') == 'same-origin'
    assert headers.get('Cross-Origin-Resource-Policy') == 'same-origin'
    assert b'analytics.micutu.com' not in body
    assert request(port, 'GET', '/api/ip/not-an-ip', cookie=cookie)[0] == 400
    assert request(port, 'GET', '/logout', cookie=cookie)[0] in (404, 405)
    assert request(port, 'POST', '/logout', cookie=cookie, origin=False)[0] == 403
    assert request(port, 'POST', '/login', 'x=' + 'a' * 5000)[0] == 413
    assert request(port, 'POST', '/login', '{}', extra={'Content-Type': 'application/json'})[0] == 415
    assert request(port, 'GET', '/live', cookie=cookie, extra={**upgrade, 'Sec-WebSocket-Version': '99'})[0] == 426
    raw = socket.create_connection(('127.0.0.1', port), timeout=5)
    raw.sendall(b'GE T/health HTTP/1.1\r\nHost: localhost\r\n\r\n')
    assert b'400' in raw.recv(256)
    raw.close()
    connection, reader = open_socket(port, cookie)
    opcode, data = frame(reader)
    assert opcode == 1
    snapshot = json.loads(data)
    assert snapshot['type'] == 'init' and snapshot['defcon'] == 5
    assert len(snapshot['access_history']) == 40
    assert b'fixture-secret' not in data and b'private-code' not in data
    # Enforce the actual viewer cap before allocating more socket buffers.
    extra_sockets = [open_socket(port, cookie) for _ in range(7)]
    for _, stream in extra_sockets:
        assert frame(stream)[0] == 1
    assert request(port, 'GET', '/live', cookie=cookie, extra=upgrade)[0] == 503
    # Anonymous callers must receive 401 rather than learning the viewer count.
    assert request(port, 'GET', '/live', extra=upgrade)[0] == 401
    for transport, stream in extra_sockets:
        stream.close()
        transport.close()
    time.sleep(.1)
    # A 5 KiB message must be rejected before full message assembly.
    oversized, stream = open_socket(port, cookie)
    assert frame(stream)[0] == 1
    mask = os.urandom(4)
    payload = b'x' * 5000
    oversized.sendall(bytes([0x81, 0xfe]) + struct.pack('!H', len(payload)) + mask + bytes(value ^ mask[index % 4] for index, value in enumerate(payload)))
    assert stream.read(1) == b''
    stream.close()
    oversized.close()
    # Follow a new line through tail -> parser -> live socket; do not touch real logs.
    stamp = datetime.now(timezone.utc).strftime('%d/%b/%Y:%H:%M:%S +0000')
    with log_path.open('a') as output:
        output.write(f'192.0.2.9 - - [{stamp}] "GET /live-probe?token=fixture-secret HTTP/1.1" 200 12 "-" "test"\n')
    for _ in range(10):
        opcode, data = frame(reader)
        payload = json.loads(data) if opcode == 1 else {}
        if payload.get('type') == 'access':
            assert payload['path'] == '/live-probe?token=[redacted]'
            break
    else:
        raise AssertionError('New tail event was not streamed')
    assert request(port, 'POST', '/logout', cookie=cookie)[0] == 302
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        opcode, data = frame(reader)
        if opcode == 8:
            assert struct.unpack('!H', data[:2])[0] == 4001
            break
    else:
        raise AssertionError('Logged-out socket remained open')
    connection.close()
    assert request(port, 'GET', '/api/report', cookie=cookie)[0] == 401
    for _ in range(5):
        assert request(port, 'POST', '/login', {'username': 'wrong', 'password': 'wrong'}, extra={'X-Real-IP': '192.0.2.200'})[0] == 401
    status, headers, _ = request(port, 'POST', '/login', {'username': 'wrong', 'password': 'wrong'}, extra={'X-Real-IP': '192.0.2.200', 'CF-Connecting-IP': '192.0.2.201', 'X-Forwarded-For': '192.0.2.202'})
    assert status == 429 and int(headers['Retry-After']) > 0
    # IPv6 hosts rotating inside a single /64 must share one throttle bucket.
    for index in range(5):
        assert request(port, 'POST', '/login', {'username': 'wrong', 'password': 'wrong'}, extra={'X-Real-IP': f'2001:db8:abcd:1::{index + 1}'})[0] == 401
    assert request(port, 'POST', '/login', {'username': 'wrong', 'password': 'wrong'}, extra={'X-Real-IP': '2001:db8:abcd:1::ff'})[0] == 429
    # Re-authenticating with an existing session cookie must rotate and revoke the old one.
    s1, h1, _ = request(port, 'POST', '/login', {'username': 'fixture', 'password': 'fixture-password-only'})
    old_cookie = h1['Set-Cookie'].split(';')[0]
    s2, h2, _ = request(port, 'POST', '/login', {'username': 'fixture', 'password': 'fixture-password-only'}, cookie=old_cookie)
    new_cookie = h2['Set-Cookie'].split(';')[0]
    assert s1 == 302 and s2 == 302 and old_cookie != new_cookie
    assert request(port, 'GET', '/api/overview', cookie=old_cookie)[0] == 401
    assert request(port, 'GET', '/api/overview', cookie=new_cookie)[0] == 200
    assert request(port, 'POST', '/logout', cookie=new_cookie)[0] == 302
    # Security Center API checks: no raw session tokens leaked, origin required for mutations.
    assert request(port, 'GET', '/api/security')[0] == 401
    assert request(port, 'GET', '/api/rules')[0] == 401
    assert request(port, 'GET', '/api/trends')[0] == 401
    assert request(port, 'POST', '/api/sessions/revoke-others', origin=False)[0] == 403
    _, ha, _ = request(port, 'POST', '/login', {'username': 'fixture', 'password': 'fixture-password-only'})
    ca = ha['Set-Cookie'].split(';')[0]
    _, hb, _ = request(port, 'POST', '/login', {'username': 'fixture', 'password': 'fixture-password-only'})
    cb = hb['Set-Cookie'].split(';')[0]
    sec_status, _, sec_body = request(port, 'GET', '/api/security', cookie=ca)
    assert sec_status == 200
    sec = json.loads(sec_body)
    assert sec['audit_persistent'] is True
    assert len(sec['active_sessions']) >= 2
    assert ca.split('=')[1] not in sec_body.decode() and cb.split('=')[1] not in sec_body.decode()
    assert request(port, 'POST', '/api/sessions/revoke-others', cookie=ca, origin=False)[0] == 403
    rev_status, _, rev_body = request(port, 'POST', '/api/sessions/revoke-others', cookie=ca)
    assert rev_status == 200 and json.loads(rev_body)['revoked'] >= 1
    assert request(port, 'GET', '/api/overview', cookie=cb)[0] == 401
    assert request(port, 'GET', '/api/overview', cookie=ca)[0] == 200
    prev_status, _, prev_body = request(port, 'POST', '/api/security/totp/preview', cookie=ca)
    assert prev_status == 200 and json.loads(prev_body)['uri'].startswith('otpauth://totp/')
    rules_status, _, rules_body = request(port, 'GET', '/api/rules', cookie=ca)
    assert rules_status == 200 and len(json.loads(rules_body)['rules']) == 12
    assert request(port, 'GET', '/api/trends?range=bogus', cookie=ca)[0] == 400
    tr_status, _, tr_body = request(port, 'GET', '/api/trends?range=24h', cookie=ca)
    tr = json.loads(tr_body)
    assert tr_status == 200 and tr['persistent'] is True and len(tr['buckets']) == 96
    assert request(port, 'POST', '/logout', cookie=ca)[0] == 302
    print('HTTP/WebSocket: authentication, origin, cookies, limits, redaction, live tail and logout revocation passed.', flush=True)


def totp_code(secret_b32, timestamp=None):
    key = base64.b32decode(secret_b32)
    step = int((time.time() if timestamp is None else timestamp) // 30)
    digest = hmac.new(key, struct.pack('!Q', step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0f
    code = struct.unpack('!I', digest[offset:offset + 4])[0] & 0x7fffffff
    return f'{code % 1000000:06d}'


def check_mfa_flow(binary):
    secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
    with tempfile.TemporaryDirectory(prefix='crystal-mfa-') as directory:
        folder = Path(directory)
        state_dir = folder / 'state'
        for name in ['public', 'src']:
            (folder / name).symlink_to(ROOT / 'traffic-analyzer' / name, target_is_directory=True)
        (folder / 'access.log').write_text('')
        (folder / 'error.log').write_text('')
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
        env = {**os.environ, 'PORT': str(port), 'APP_ORIGIN': f'http://127.0.0.1:{port}', 'ACCESS_LOG_PATH': str(folder / 'access.log'), 'ERROR_LOG_PATH': str(folder / 'error.log'), 'STATE_DIR': str(state_dir), 'ADMIN_USER': 'fixture', 'ADMIN_PASS_HASH': FIXTURE_HASH, 'ADMIN_TOTP_SECRET': secret}
        env.pop('CRYSTAL_ENV', None)
        with (folder / 'server.log').open('w+') as log:
            process = subprocess.Popen([str(Path(binary).resolve())], cwd=folder, env=env, stdout=log, stderr=log, start_new_session=True)
            try:
                for _ in range(100):
                    if process.poll() is not None:
                        raise RuntimeError('MFA test server exited early')
                    try:
                        if request(port, 'GET', '/health')[0] == 200:
                            break
                    except OSError:
                        time.sleep(.1)
                else:
                    raise RuntimeError('MFA test server did not become ready')
                assert request(port, 'GET', '/login/mfa')[0] == 302
                status, headers, _ = request(port, 'POST', '/login', {'username': 'fixture', 'password': 'fixture-password-only'})
                assert status == 302 and headers.get('Location') == '/login/mfa', (status, headers)
                mfa_cookie = headers['Set-Cookie'].split(';')[0]
                assert mfa_cookie.startswith('__Host-crystal-mfa=')
                # Pending MFA cookie must never authorize operator APIs or sockets.
                assert request(port, 'GET', '/api/overview', cookie=mfa_cookie)[0] == 401
                assert request(port, 'GET', '/login/mfa', cookie=mfa_cookie)[0] == 200
                assert request(port, 'POST', '/login/mfa', {'code': '000000'}, cookie=mfa_cookie, origin=False)[0] == 403
                code = totp_code(secret)
                wrong = '999999' if code != '999999' else '111111'
                assert request(port, 'POST', '/login/mfa', {'code': wrong}, cookie=mfa_cookie)[0] == 401
                status, headers, _ = request(port, 'POST', '/login/mfa', {'code': code}, cookie=mfa_cookie)
                assert status == 302 and headers.get('Location') == '/', (status, headers)
                session_cookie = [v for k, v in headers.items() if k.lower() == 'set-cookie'][0]
                if '__Host-crystal=' not in session_cookie:
                    raise AssertionError(f'Missing session cookie: {headers}')
                import re
                match = re.search(r'__Host-crystal=[0-9a-f]+', session_cookie)
                assert match, session_cookie
                cookie = match.group(0)
                assert request(port, 'GET', '/api/security', cookie=cookie)[0] == 200
                # Replaying the exact same accepted TOTP code must fail.
                _, h_replay, _ = request(port, 'POST', '/login', {'username': 'fixture', 'password': 'fixture-password-only'})
                mfa_cookie_2 = h_replay['Set-Cookie'].split(';')[0]
                assert request(port, 'POST', '/login/mfa', {'code': code}, cookie=mfa_cookie_2)[0] == 401
                audit_path = state_dir / 'auth-audit.jsonl'
                assert audit_path.exists()
                audit_text = audit_path.read_text()
                assert 'mfa_success' in audit_text and 'mfa_failure' in audit_text
                assert secret not in audit_text and code not in audit_text and 'fixture-password-only' not in audit_text
                print('MFA/TOTP: challenge flow, replay guard, origin checks and durable audit passed.', flush=True)
            except BaseException:
                log.flush()
                log.seek(0)
                print(log.read()[-5000:])
                raise
            finally:
                import signal
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', required=True)
    parser.add_argument('--browser', action='store_true')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='crystal-verify-') as directory:
        folder = Path(directory)
        state_dir = folder / 'state'
        for name in ['public', 'src']:
            (folder / name).symlink_to(ROOT / 'traffic-analyzer' / name, target_is_directory=True)
        access = folder / 'access.log'
        stamp = datetime.now(timezone.utc).strftime('%d/%b/%Y:%H:%M:%S +0000')
        lines = []
        for index in range(40):
            path = '/search?q=UNION%20SELECT&token=fixture-secret' if index % 10 == 0 else f'/api/resource-{index % 4}?code=private-code'
            status = 503 if index % 5 == 0 else 200
            lines.append(f'192.0.2.{index % 3 + 1} - - [{stamp}] "GET {path} HTTP/1.1" {status} 120 "https://example.com/?code=private-code" "Mozilla/5.0"')
        access.write_text('\n'.join(lines) + '\n')
        (folder / 'error.log').write_text('')
        # Choose a free test port; the application itself never silently changes ports.
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
        env = {**os.environ, 'PORT': str(port), 'APP_ORIGIN': f'http://127.0.0.1:{port}', 'ACCESS_LOG_PATH': str(access), 'ERROR_LOG_PATH': str(folder / 'error.log'), 'STATE_DIR': str(state_dir), 'ADMIN_USER': 'fixture', 'ADMIN_PASS_HASH': FIXTURE_HASH}
        env.pop('CRYSTAL_ENV', None)
        with (folder / 'server.log').open('w+') as log:
            process = subprocess.Popen([str(Path(args.binary).resolve())], cwd=folder, env=env, stdout=log, stderr=log, start_new_session=True)
            try:
                for _ in range(100):
                    if process.poll() is not None:
                        raise RuntimeError('Test server exited early')
                    try:
                        if request(port, 'GET', '/health')[0] == 200:
                            break
                    except OSError:
                        time.sleep(.1)
                else:
                    raise RuntimeError('Test server did not become ready')
                checks(port, access)
                if args.browser:
                    subprocess.run(['node', str(ROOT / 'traffic-analyzer/test/browser.cjs')], env={**env, 'TEST_ACCESS_LOG': str(access)}, check=True)
            except BaseException:
                log.flush()
                log.seek(0)
                print(log.read()[-5000:])
                raise
            finally:
                import signal
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
    check_mfa_flow(args.binary)


if __name__ == '__main__':
    main()
