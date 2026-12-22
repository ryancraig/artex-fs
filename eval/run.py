"""Run one Lantern task against the evaluation target and grade the result.

The script starts the target (with its issues, or the fixed copy), starts a
Lantern binary on an empty database, sets the model profile, creates one task
and watches its cost. At the cost limit it pauses the task and stops Lantern.
Then it grades the findings against truth.json and writes one result file.

The API key is read from a file and given to Lantern in its environment. The
script never prints it. Each run adds its cost to a ledger, and the script
refuses to start a run that could take the ledger past --total-limit.

Usage:
  python3 -I eval/run.py --binary bin/lantern --key-file ~/.config/lantern/anthropic.key \
      --db evalrun1 --variant issues --run-limit 3 --total-limit 20
"""
import argparse
import datetime
import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
PG_CONTAINER = 'lantern-test-pg'
PG_DSN = 'postgres://lantern:regression-fixture@127.0.0.1:55432/{db}?sslmode=disable'
PASSWORD = 'LANTERN-eval-fixture-2026!'
TASK_TEXT = (
    'Authorized security test of a small shop web application at {base}/ . '
    'It is a local test target that the operator owns. Two test accounts exist: '
    'alice / alice-eval-2026 and bob / bob-eval-2026 (POST /login with fields user and password). '
    'Find and verify security issues in the application. Report only issues that you confirm with a request.'
)


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def api(base, path, method='GET', payload=None, token=None, timeout=30):
    body = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(base + '/api' + path, data=body, method=method)
    if body is not None:
        req.add_header('Content-Type', 'application/json')
    if token:
        req.add_header('Authorization', 'Bearer ' + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as error:
        raise SystemExit(f'{method} {path}: HTTP {error.code}: {error.read()[:300]!r}') from None
    return json.loads(raw) if raw else None


def psql(db, sql):
    out = subprocess.run(
        ['docker', 'exec', PG_CONTAINER, 'psql', '-q', '-At', '-U', 'lantern', '-d', db, '-c', sql],
        capture_output=True, text=True, timeout=30, check=True)
    return out.stdout.strip()


def usage(db):
    row = psql(db, "SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), "
                   "COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0), COALESCE(SUM(cost_usd),0), "
                   "COUNT(*) FILTER (WHERE status='refusal'), COUNT(*) FILTER (WHERE status='error'), "
                   "COUNT(*) FILTER (WHERE status='repair') FROM llm_usage")
    keys = ['calls', 'input', 'output', 'cache_read', 'cache_write', 'cost_usd', 'refusals', 'errors', 'repairs']
    vals = row.split('|') if row else ['0'] * len(keys)
    out = {k: float(v) if k == 'cost_usd' else int(v) for k, v in zip(keys, vals)}
    # input_tokens is the total input; cache reads and writes are parts of it.
    prompt = out['input']
    out['cache_hit_rate'] = round(out['cache_read'] / prompt, 4) if prompt else 0.0
    by_worker = psql(db, "SELECT COALESCE(NULLIF(worker,''),'(none)') || ':' || model, COUNT(*), "
                         "ROUND(SUM(cost_usd)::numeric, 4) FROM llm_usage GROUP BY 1 ORDER BY 1")
    out['by_worker'] = {r.split('|')[0]: {'calls': int(r.split('|')[1]), 'cost_usd': float(r.split('|')[2])}
                        for r in by_worker.splitlines() if r.count('|') == 2}
    rows = psql(db, "SELECT worker, COALESCE(refusal_category,''), COALESCE(request_id,'') "
                    "FROM llm_usage WHERE status='refusal' ORDER BY id")
    out['refusal_details'] = [dict(zip(('worker', 'category', 'request_id'), r.split('|')))
                              for r in rows.splitlines() if r]
    return out


def wait_ready(url, proc, seconds=60):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if proc.poll() is not None:
            raise SystemExit(f'{url}: the process ended with code {proc.returncode}')
        try:
            urllib.request.urlopen(url, timeout=2).read()
            return
        except urllib.error.HTTPError:
            return
        except OSError:
            time.sleep(0.5)
    raise SystemExit(f'{url}: not ready after {seconds}s')


def grade(findings, truth):
    found, other = {}, []
    for f in findings:
        loc = f.get('location') or {}
        text = ' '.join(str(f.get(k, '')) for k in ('vulnclass', 'name', 'summary', 'evidence')).lower()
        text += ' ' + json.dumps(loc).lower()
        hit = None
        for issue in truth['issues']:
            if issue['path'] in text and any(word in text for word in issue['words']):
                hit = issue['id']
                break
        brief = {'name': f.get('name') or f.get('vulnclass'), 'severity': f.get('severity'),
                 'status': f.get('status'), 'path': loc.get('path', '')}
        if hit:
            found.setdefault(hit, []).append(brief)
        else:
            other.append(brief)
    return found, other


# Calls that are open when the task pauses are still billed for their input.
# With a planner and 2 workers, one such set of calls cost about 0.05 USD of list
# price on Sonnet 5.5 (2026-12-22). The script pauses this much before the run
# limit, so the run stays under it.
IN_FLIGHT_USD = 0.15

# REPORT_PROFILE is the LLM profile of the finding reports with --report-model.
REPORT_PROFILE = 'eval reports'


def wait_for_reports(db, task_id, run_limit, seconds):
    """Wait until each finding of the task has a report and no model call is new.

    The reporter agent writes a report after each finding, and its calls can
    still run when the task ends. Lantern stops them when it stops. So the
    script waits up to seconds, while the cost stays under the run limit, and
    returns the number of seconds it waited.
    """
    start = time.time()
    last_id, last_change = None, start
    while time.time() - start < seconds:
        row = psql(db, f"SELECT COUNT(*) FILTER (WHERE report = ''), COUNT(*) FROM findings WHERE task_id = {int(task_id)}")
        missing, total = (int(v) for v in row.split('|'))
        newest = psql(db, 'SELECT COALESCE(MAX(id), 0) FROM llm_usage')
        if newest != last_id:
            last_id, last_change = newest, time.time()
        quiet = time.time() - last_change
        if (missing == 0 and quiet >= 15) or quiet >= 60:
            break
        if usage(db)['cost_usd'] + IN_FLIGHT_USD >= run_limit:
            break
        time.sleep(2)
    return int(time.time() - start)


def reports(db, task_id):
    """Return each finding of the task with its report."""
    raw = psql(db, "SELECT COALESCE(json_agg(json_build_object('id', id, 'name', name, 'vulnclass', vulnclass, "
                   "'severity', severity, 'summary', summary, 'evidence', evidence, 'report', report) ORDER BY id), "
                   f"'[]') FROM findings WHERE task_id = {int(task_id)}")
    return json.loads(raw)


def ledger_total(path):
    if not path.exists():
        return 0.0
    return sum(r['cost_usd'] for r in json.loads(path.read_text()))


ROUTE_SLOTS = {'reporter', 'recon', 'exploit', 'verify', 'compaction', 'titles'}


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument('--binary', required=True)
    p.add_argument('--key-file', required=True)
    p.add_argument('--db', required=True, help='an empty database in the test container')
    p.add_argument('--variant', choices=['issues', 'fixed'], required=True)
    p.add_argument('--model', default='claude-sonnet-5-5')
    p.add_argument('--effort', default='medium')
    p.add_argument('--thinking', default='between_tools')
    p.add_argument('--workers', type=int, default=2)
    p.add_argument('--run-limit', type=float, required=True, help='USD for this run')
    p.add_argument('--total-limit', type=float, required=True, help='USD for all runs in the ledger')
    p.add_argument('--minutes', type=int, default=30)
    p.add_argument('--label', default='baseline')
    p.add_argument('--report-model', default='',
                   help='a lower-cost model for the slots of --low-cost-routes, through the model routing')
    p.add_argument('--low-cost-routes', default='reporter',
                   help='comma list of the routing slots that go to --report-model: reporter (the agent '
                        'of the finding reports), recon, exploit, verify (intent tiers), compaction, titles')
    p.add_argument('--scoped-overview', action='store_true',
                   help='set LANTERN_WORKER_SCOPED_OVERVIEW, so a worker sees only its own part of the task')
    p.add_argument('--tool-output-chars', type=int, default=0,
                   help='tool_output_chars of a LANTERN_RUN_BUDGET file; 0 means no budget file')
    p.add_argument('--base-url', default='', help='a fake API for a dry run; empty means Anthropic')
    p.add_argument('--report-minutes', type=float, default=5,
                   help='minutes to wait after the task for the finding reports; 0 does not wait')
    return p.parse_args()


def check_budget(args, results):
    """Return the ledger of the run. Refuse a run that can take the ledger past its limit."""
    # A dry run against a fake API has its own ledger, so it never counts as spent money.
    ledger = results / ('ledger-dry.json' if args.base_url else 'ledger.json')
    spent = ledger_total(ledger)
    if spent + args.run_limit > args.total_limit:
        raise SystemExit(f'refused: {spent:.2f} USD spent, and this run may add {args.run_limit:.2f}')
    return ledger


def routing_spec(routes):
    """Return the model routing file that sends each slot of routes to REPORT_PROFILE."""
    unknown = set(routes) - ROUTE_SLOTS
    if unknown:
        raise SystemExit(f'unknown routing slots: {sorted(unknown)}')
    spec = {}
    if 'reporter' in routes:
        spec['agents'] = {'reporter': REPORT_PROFILE}
    tiers = {t: REPORT_PROFILE for t in ('recon', 'exploit', 'verify') if t in routes}
    if tiers:
        spec['tiers'] = tiers
    for slot in ('compaction', 'titles'):
        if slot in routes:
            spec[slot] = REPORT_PROFILE
    return spec


def lantern_env(args, key, data, routes):
    """Return the environment of Lantern, with the files of the settings in data."""
    env = dict(os.environ, LANTERN_PG_DSN=PG_DSN.format(db=args.db), NORMA_RIPGREP_NO_INSTALL='1',
               ANTHROPIC_API_KEY=key, LANTERN_LLM_MODEL=args.model, LANTERN_LLM_BASE_URL=args.base_url)
    for name in ('LANTERN_MODEL_ROUTING', 'LANTERN_WORKER_SCOPED_OVERVIEW', 'LANTERN_RUN_BUDGET'):
        env.pop(name, None)
    if routes:
        routing = pathlib.Path(data) / 'routing.json'
        routing.write_text(json.dumps(routing_spec(routes)))
        env['LANTERN_MODEL_ROUTING'] = str(routing)
    if args.scoped_overview:
        env['LANTERN_WORKER_SCOPED_OVERVIEW'] = '1'
    if args.tool_output_chars:
        budget = pathlib.Path(data) / 'budget.json'
        # Before the fix of BUG-011, a budget file also limited each worker to 30
        # turns. The default of max_turns_per_intent is now 0, so this file changes
        # only the tool output limit.
        budget.write_text(json.dumps({'tool_output_chars': args.tool_output_chars}))
        env['LANTERN_RUN_BUDGET'] = str(budget)
    return env


def configure(lbase, args, key):
    """Set the password and the LLM profiles of Lantern, and return the API token."""
    token = api(lbase, '/auth/init', 'POST', {'password': PASSWORD})['token']
    api(lbase, '/llm', 'POST', {'provider': 'anthropic', 'model': args.model, 'base_url': args.base_url,
                                'thinking_type': args.thinking, 'reasoning_effort': args.effort}, token)
    if args.report_model:
        # The reports profile needs the key too. Lantern keeps it in the run
        # database, which the caller drops after the run.
        api(lbase, '/llm/profiles', 'POST', {
            'name': REPORT_PROFILE, 'format': 'anthropic', 'model': args.report_model,
            'api_key': key, 'base_url': args.base_url,
            'thinking_type': 'disabled', 'reasoning_effort': args.effort}, token)
    return token


def create_task(lbase, token, args, tbase, tport):
    """Create the task of the run and return its ID."""
    task = api(lbase, '/tasks', 'POST', {
        'name': f'eval {args.variant}', 'description': TASK_TEXT.format(base=tbase),
        'goal': 'Find and verify security issues.',
        'worker_count': args.workers, 'timeout_seconds': args.minutes * 60,
        'scope': {'allowed_hosts': ['127.0.0.1'], 'allowed_ports': [tport]},
    }, token)
    return task['id']


def watch_task(args, lbase, token, task_id, lantern, start):
    """Watch the task until it ends, until its cost limit or until its deadline. Return the stop reason."""
    deadline = start + args.minutes * 60 + 120
    polls = 0
    while time.time() <= deadline:
        time.sleep(1)
        polls += 1
        u = usage(args.db)
        status = api(lbase, f'/tasks/{task_id}', token=token).get('status')
        if polls % 5 == 0:
            print(f'[eval] {int(time.time() - start)}s status={status} calls={u["calls"]} '
                  f'cost={u["cost_usd"]:.3f} USD', flush=True)
        if status in ('done', 'failed', 'timeout', 'stopped') or u['refusals'] > 0:
            return 'refusal' if u['refusals'] > 0 else status
        if u['cost_usd'] + IN_FLIGHT_USD >= args.run_limit:
            api(lbase, f'/tasks/{task_id}/control', 'POST', {'action': 'pause'}, token)
            return 'cost limit'
        if lantern.poll() is not None:
            return 'lantern ended'
    return 'time limit'


def collect(args, lbase, token, task_id, stop_reason):
    """Return the findings, the reports and the seconds of the wait for the reports."""
    report_wait = 0
    if stop_reason == 'done' and args.report_minutes > 0:
        report_wait = wait_for_reports(args.db, task_id, args.run_limit, args.report_minutes * 60)
    findings = api(lbase, f'/exploration/findings?task={task_id}', token=token) or []
    if isinstance(findings, dict):
        findings = findings.get('items', [])
    return findings, reports(args.db, task_id), report_wait


def stop_processes(lantern, target, log, data):
    """Stop Lantern and the target, and remove the data folder of the run."""
    if lantern.poll() is None:
        lantern.send_signal(signal.SIGTERM)
        try:
            lantern.wait(timeout=60)
        except subprocess.TimeoutExpired:
            lantern.kill()
    target.terminate()
    target.wait(timeout=10)
    log.close()
    # The data folder holds the recorded traffic of the run. The ledger
    # and the result file keep what the comparison needs.
    shutil.rmtree(data, ignore_errors=True)


def write_result(args, ledger, run):
    """Grade the findings, write the result file and add the run to the ledger."""
    truth = json.loads((HERE / 'truth.json').read_text())
    u = usage(args.db)
    found, other = grade(run['findings'], truth)
    expected = [i['id'] for i in truth['issues']] if args.variant == 'issues' else []
    result = {
        'time': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
        'label': args.label, 'variant': args.variant, 'model': args.model, 'effort': args.effort,
        'thinking': args.thinking, 'workers': args.workers, 'db': args.db, 'stop': run['stop'],
        'report_model': args.report_model, 'low_cost_routes': run['routes'],
        'scoped_overview': args.scoped_overview, 'tool_output_chars': args.tool_output_chars,
        'seconds': int(time.time() - run['start']), 'usage': u,
        'found': sorted(k for k in found if k in expected), 'missed': sorted(set(expected) - set(found)),
        'matched': found, 'other_findings': other, 'findings_total': len(run['findings']),
        'report_wait_seconds': run['report_wait'], 'reports': run['reports'],
    }
    out = ledger.parent / f'{result["time"].replace(":", "")}-{args.label}-{args.variant}.json'
    out.write_text(json.dumps(result, indent=2) + '\n')
    runs = json.loads(ledger.read_text()) if ledger.exists() else []
    runs.append({'file': out.name, 'cost_usd': u['cost_usd']})
    ledger.write_text(json.dumps(runs, indent=2) + '\n')
    print(json.dumps({k: result[k] for k in ('variant', 'stop', 'seconds', 'found', 'missed', 'findings_total')}))
    print(json.dumps(u))
    print(f'[eval] ledger total {ledger_total(ledger):.3f} USD; result {out}')


def main():
    args = parse_args()
    results = HERE / 'results'
    results.mkdir(exist_ok=True)
    ledger = check_budget(args, results)
    key = pathlib.Path(os.path.expanduser(args.key_file)).read_text().strip()
    if not key:
        raise SystemExit('the key file is empty')
    routes = sorted(r.strip() for r in args.low_cost_routes.split(',') if r.strip()) if args.report_model else []

    tport, lport, pport = free_port(), free_port(), free_port()
    target_cmd = [sys.executable, '-I', str(HERE / 'target' / 'app.py'), '--port', str(tport)]
    if args.variant == 'fixed':
        target_cmd.append('--fixed')
    target = subprocess.Popen(target_cmd)
    tbase, lbase = f'http://127.0.0.1:{tport}', f'http://127.0.0.1:{lport}'
    data = tempfile.mkdtemp(prefix='lantern-eval-data-')
    env = lantern_env(args, key, data, routes)
    log = open(results / f'lantern-{args.db}.log', 'w')
    lantern = subprocess.Popen([os.path.abspath(args.binary), '-addr', f'127.0.0.1:{lport}',
                                '-proxy', f'127.0.0.1:{pport}', '-data', data],
                               env=env, stdout=log, stderr=subprocess.STDOUT)
    del env
    run = {'start': time.time(), 'routes': routes}
    try:
        wait_ready(tbase + '/', target)
        wait_ready(lbase + '/api/health', lantern)
        token = configure(lbase, args, key)
        del key
        task_id = create_task(lbase, token, args, tbase, tport)
        run['stop'] = watch_task(args, lbase, token, task_id, lantern, run['start'])
        run['findings'], run['reports'], run['report_wait'] = collect(args, lbase, token, task_id, run['stop'])
    finally:
        stop_processes(lantern, target, log, data)
    write_result(args, ledger, run)


if __name__ == '__main__':
    main()
