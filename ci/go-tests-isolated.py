"""Run every Go test with a fresh PostgreSQL database and process.

Several packages persist task/provider fixtures and start background managers.
Separate processes and databases prevent those fixtures from affecting another
test. Test discovery is automatic: no failing test is filtered out.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import urllib.parse
import uuid

parser = argparse.ArgumentParser()
parser.add_argument('--output', default='artifacts/go-tests')
parser.add_argument('--package', action='append', dest='packages')
parser.add_argument('--jobs', type=int, default=1, help='number of tests that run at the same time')
parser.add_argument('--race', action='store_true', help='build the test binaries with the race detector')
args = parser.parse_args()
if not 1 <= args.jobs <= 32:
    parser.error('--jobs must be 1 to 32')
admin = os.environ['LANTERN_TEST_ADMIN_DSN']
output = Path(args.output).resolve()
output.mkdir(parents=True, exist_ok=True)
root = Path(__file__).resolve().parents[1]


def database_sql(statement):
    subprocess.run(['psql', '--dbname', admin, '-X', '-v', 'ON_ERROR_STOP=1', '-c', statement],
                   check=True, capture_output=True, text=True)


def test_dsn(name):
    return urllib.parse.urlunsplit(urllib.parse.urlsplit(admin)._replace(path='/' + name))


packages = subprocess.check_output([
    'go', 'list', '-f', '{{.ImportPath}}|{{.Dir}}|{{len .TestGoFiles}}|{{len .XTestGoFiles}}',
    *(args.packages or ['./...'])], cwd=root, text=True).splitlines()
summary = {'passed': [], 'failed': [], 'skipped_subtests': []}
lock = threading.Lock()


def record(kind, label, log=''):
    """Record and print one result. The lock keeps the output of a test together."""
    with lock:
        summary[kind].append(label)
        print('PASS' if kind == 'passed' else 'FAIL', label, flush=True)
        if kind == 'failed':
            print(log[-12000:], flush=True)
        else:
            summary['skipped_subtests'].extend(line for line in log.splitlines() if '--- SKIP:' in line)


def run_test(binary, directory, import_path, name):
    """Run one test in its own process with its own database."""
    database = 'lantern_test_' + uuid.uuid4().hex
    label = import_path + '/' + name
    key = import_path.replace('/', '_') + '-' + name
    database_sql(f'CREATE DATABASE "{database}"')
    env = dict(os.environ, LANTERN_PG_DSN=test_dsn(database), NORMA_RIPGREP_NO_INSTALL='1')
    try:
        result = subprocess.run([str(binary), '-test.v', '-test.timeout=90s',
                                 '-test.run', '^' + re.escape(name) + '$'],
                                cwd=directory, env=env, capture_output=True, text=True,
                                timeout=100)
        log = result.stdout + result.stderr
        (output / (key + '.log')).write_text(log)
        db_skipped = any(reason in log.lower() for reason in (
            'postgres unavailable', 'no database config', 'requires isolated lantern_pg_dsn',
            'requires isolated lantern_pg_dsn'))
        record('failed' if result.returncode or db_skipped else 'passed', label, log)
    except subprocess.TimeoutExpired:
        record('failed', label, 'timeout')
    finally:
        database_sql(f'DROP DATABASE "{database}" WITH (FORCE)')


with tempfile.TemporaryDirectory(prefix='lantern-test-binaries-') as temporary, \
        ThreadPoolExecutor(max_workers=args.jobs) as pool:
    pending = []
    for index, package in enumerate(packages):
        import_path, directory, internal, external = package.split('|')
        if int(internal) + int(external) == 0:
            continue
        binary = Path(temporary) / f'package-{index}.test'
        build = ['go', 'test', '-c'] + (['-race'] if args.race else []) + ['-o', str(binary), import_path]
        subprocess.run(build, cwd=root, check=True)
        discovery_env = dict(os.environ)
        discovery_env.pop('LANTERN_PG_DSN', None)
        listing = subprocess.check_output([str(binary), '-test.list', '^Test'], cwd=directory,
                                          env=discovery_env, text=True)
        tests = [name for name in listing.splitlines() if re.fullmatch(r'Test\w+', name)]
        pending.extend(pool.submit(run_test, binary, directory, import_path, name) for name in tests)
    for future in pending:
        future.result()
(output / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
print(f'{len(summary["passed"])} passed; {len(summary["failed"])} failed; '
      f'{len(summary["skipped_subtests"])} reported skips', flush=True)
raise SystemExit(1 if summary['failed'] else 0)
