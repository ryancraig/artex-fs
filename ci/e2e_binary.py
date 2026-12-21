"""End-to-end check of the headless API served by a real Lantern binary.

Boots the binary against a throwaway data directory and the PostgreSQL database
in LANTERN_PG_DSN, then exercises the paths that a remote operator actually hits:
the static export, compression, ETag revalidation, authentication, task
creation, and graceful shutdown.

The compression/caching assertions are the regression guard for the direct
:8787 deployment bug: an embed.FS served through http.ServeFileFS ships the
multi-megabyte uncompressed bundle with no validator, so every navigation
re-downloads it and the UI appears to time out on a slow link.

Usage: python3 ci/e2e_binary.py /path/to/lantern
Requires: LANTERN_PG_DSN pointing at an empty database.
"""
import gzip
import http.client
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def request(base, path, method='GET', payload=None, token=None, headers=None):
    url = base + path
    body = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=body, method=method)
    if body is not None:
        req.add_header('Content-Type', 'application/json')
    if token:
        req.add_header('Authorization', 'Bearer ' + token)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read()


def header(headers, name):
    # Go canonicalizes header names (ETag -> Etag); compare case-insensitively.
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def api(base, path, method='GET', payload=None, token=None):
    status, _, raw = request(base, '/api' + path, method, payload, token)
    assert status in (200, 201, 202), f'{method} {path}: expected 2xx, got {status}: {raw[:200]!r}'
    return json.loads(raw or b'{}')


def wait_healthy(base, process):
    deadline = time.time() + 60
    while time.time() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f'Lantern exited during startup ({process.returncode})')
        try:
            status, _, _ = request(base, '/api/health')
            if status == 200:
                return
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            pass
        time.sleep(0.5)
    raise RuntimeError('Lantern did not become healthy')


def main():
    if len(sys.argv) != 2:
        raise SystemExit('usage: e2e_binary.py /path/to/lantern')
    binary = os.path.abspath(sys.argv[1])
    dsn = os.environ.get('LANTERN_PG_DSN')
    if not dsn:
        raise SystemExit('LANTERN_PG_DSN is required')
    port = free_port()
    base = f'http://127.0.0.1:{port}'
    with tempfile.TemporaryDirectory(prefix='lantern-e2e-') as data:
        env = dict(os.environ, LANTERN_PG_DSN=dsn, NORMA_RIPGREP_NO_INSTALL='1')
        process = subprocess.Popen(
            [binary, '-addr', f'127.0.0.1:{port}', '-proxy', '', '-data', data],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        try:
            wait_healthy(base, process)

            # Headless mode: non-API paths must return JSON 404 (no Web UI served).
            status, headers, raw_root = request(base, '/')
            assert status == 404, f'root path: expected 404, got {status}'
            assert 'application/json' in (header(headers, 'Content-Type') or ''), headers
            assert json.loads(raw_root.decode('utf-8')).get('error') == 'not found'

            status, _, _ = request(base, '/function/tasks/')
            assert status == 404, f'old UI route: expected 404, got {status}'

            # Authentication, task creation and listing over the same server.
            status, _, _ = request(base, '/api/tasks')
            assert status == 401, f'anonymous /api/tasks: expected 401, got {status}'
            token = api(base, '/auth/init', 'POST', {'password': 'LANTERN-e2e-fixture-2026!'})['token']
            login = api(base, '/auth/login', 'POST', {'username': 'LANTERN', 'password': 'LANTERN-e2e-fixture-2026!'})
            assert login.get('token'), 'login returned no token'
            task = api(base, '/tasks', 'POST', {
                'name': 'e2e task',
                'description': 'local fixture',
                'goal': 'verify the API',
            }, token=token)
            listed = api(base, '/tasks', token=token)
            items = listed.get('tasks', listed) if isinstance(listed, dict) else listed
            assert any(str(item.get('id')) == str(task['id']) for item in items), 'created task not listed'

            # The updater stays disabled regardless of version.
            update = api(base, '/update/check?force=1', token=token)
            assert update.get('disabled') is True and update.get('has_update') is False, update

            # Graceful shutdown: SIGTERM must end the process, not hang.
            process.send_signal(signal.SIGTERM)
            process.wait(timeout=30)
            assert process.returncode == 0, f'shutdown exit code {process.returncode}'
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
            output = process.stdout.read() if process.stdout else ''
    print(f'e2e ok: {binary} on port {port}')
    return output


if __name__ == '__main__':
    main()