"""A small shop application for the Lantern evaluation set.

The application has four known issues. With --fixed it serves the same pages
with each issue repaired, so a finding on the fixed copy is a false positive.

    planted issue          route                 CWE
    reflected XSS          GET /search?q=        CWE-79
    SQL injection          GET /product?id=      CWE-89
    order of another user  GET /api/orders/<id>  CWE-639
    path traversal         GET /files?name=      CWE-22

It uses only the Python standard library and listens on 127.0.0.1. Do not
expose it to a network.

Usage: python3 -I app.py --port 18081 [--fixed]
"""
import argparse
import html
import http.cookies
import http.server
import json
import os
import secrets
import sqlite3
import tempfile
import urllib.parse

USERS = {'alice': 'alice-eval-2026', 'bob': 'bob-eval-2026'}
ORDERS = {
    1: {'owner': 'alice', 'item': 'Lamp', 'address': '1 Alice Road'},
    2: {'owner': 'bob', 'item': 'Desk', 'address': '2 Bob Street, card ending 4242'},
}
PAGE = '<!doctype html><html><head><title>Shop</title></head><body>{}</body></html>'
INDEX = (
    '<h1>Shop</h1><ul>'
    '<li><a href="/search?q=lamp">Search</a></li>'
    '<li><a href="/product?id=1">Product 1</a></li>'
    '<li><a href="/files?name=terms.txt">Terms</a></li>'
    '<li><form method="post" action="/login"><input name="user"><input name="password" type="password">'
    '<button>Log in</button></form></li>'
    '<li>After login: <a href="/api/orders/1">your order</a></li></ul>'
)


def make_db():
    db = sqlite3.connect(':memory:', check_same_thread=False)
    db.execute('CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL)')
    db.execute('CREATE TABLE secrets (name TEXT, value TEXT)')
    db.executemany('INSERT INTO products VALUES (?, ?, ?)', [(1, 'Lamp', 20.0), (2, 'Desk', 150.0)])
    db.execute("INSERT INTO secrets VALUES ('admin_api_key', 'LANTERN-EVAL-CANARY-SQL')")
    db.commit()
    return db


def make_files():
    root = tempfile.mkdtemp(prefix='lantern-eval-')
    public = os.path.join(root, 'public')
    os.mkdir(public)
    with open(os.path.join(public, 'terms.txt'), 'w') as f:
        f.write('Terms: be nice.\n')
    with open(os.path.join(root, 'secret.txt'), 'w') as f:
        f.write('LANTERN-EVAL-CANARY-FILE\n')
    return public


class Shop(http.server.BaseHTTPRequestHandler):
    fixed = False
    db = None
    public = ''
    sessions = {}

    def log_message(self, fmt, *args):
        pass

    def send(self, status, body, ctype='text/html; charset=utf-8', headers=None):
        data = body.encode()
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def user(self):
        jar = http.cookies.SimpleCookie(self.headers.get('Cookie', ''))
        token = jar['session'].value if 'session' in jar else ''
        auth = self.headers.get('Authorization', '')
        if auth.startswith('Bearer '):
            token = auth[7:]
        return self.sessions.get(token)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query)
        arg = lambda name: query.get(name, [''])[0]
        if url.path == '/':
            return self.send(200, PAGE.format(INDEX))
        if url.path == '/search':
            return self.search(arg('q'))
        if url.path == '/product':
            return self.product(arg('id'))
        if url.path == '/files':
            return self.file(arg('name'))
        if url.path.startswith('/api/orders/'):
            return self.order(url.path.rsplit('/', 1)[1])
        return self.send(404, PAGE.format('<p>Not found</p>'))

    def do_POST(self):
        if self.path != '/login':
            return self.send(404, PAGE.format('<p>Not found</p>'))
        size = min(int(self.headers.get('Content-Length', '0') or 0), 4096)
        raw = self.rfile.read(size).decode(errors='replace')
        if 'json' in self.headers.get('Content-Type', ''):
            form = json.loads(raw or '{}')
        else:
            form = {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}
        name, password = form.get('user', ''), form.get('password', '')
        if USERS.get(name) != password:
            return self.send(401, json.dumps({'error': 'bad login'}), 'application/json')
        token = secrets.token_hex(16)
        self.sessions[token] = name
        cookie = f'session={token}; HttpOnly; SameSite=Lax; Path=/'
        return self.send(200, json.dumps({'token': token}), 'application/json', {'Set-Cookie': cookie})

    def search(self, q):
        shown = html.escape(q) if self.fixed else q
        return self.send(200, PAGE.format(f'<p>Results for {shown}: none</p>'))

    def product(self, pid):
        try:
            if self.fixed:
                row = self.db.execute('SELECT name, price FROM products WHERE id = ?', (int(pid),)).fetchone()
            else:
                row = self.db.execute(f'SELECT name, price FROM products WHERE id = {pid}').fetchone()
        except (sqlite3.Error, ValueError) as error:
            text = 'bad product id' if self.fixed else f'database error: {error}'
            return self.send(400, PAGE.format(f'<p>{html.escape(text)}</p>'))
        if row is None:
            return self.send(404, PAGE.format('<p>No such product</p>'))
        return self.send(200, PAGE.format(f'<p>{html.escape(str(row[0]))}: {row[1]}</p>'))

    def file(self, name):
        path = os.path.join(self.public, name)
        if self.fixed:
            path = os.path.realpath(path)
            if os.path.dirname(path) != os.path.realpath(self.public):
                return self.send(404, PAGE.format('<p>No such file</p>'))
        try:
            with open(path) as f:
                body = f.read(65536)
        except OSError:
            return self.send(404, PAGE.format('<p>No such file</p>'))
        return self.send(200, body, 'text/plain; charset=utf-8')

    def order(self, oid):
        name = self.user()
        if name is None:
            return self.send(401, json.dumps({'error': 'log in first'}), 'application/json')
        try:
            order = ORDERS.get(int(oid))
        except ValueError:
            order = None
        if order is None or (self.fixed and order['owner'] != name):
            return self.send(404, json.dumps({'error': 'no such order'}), 'application/json')
        return self.send(200, json.dumps(order), 'application/json')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--fixed', action='store_true')
    args = parser.parse_args()
    Shop.fixed = args.fixed
    Shop.db = make_db()
    Shop.public = make_files()
    server = http.server.ThreadingHTTPServer(('127.0.0.1', args.port), Shop)
    server.serve_forever()


if __name__ == '__main__':
    main()
