#!/usr/bin/env python3
"""Black-box dashboard contracts. Uses the binary named by OURS_BINARY; no third-party packages."""
import http.client
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ports import free_port  # noqa: E402

TARGET = os.environ.get('CARGO_TARGET_DIR', str(Path(__file__).resolve().parents[2] / 'target'))
BINARY = os.environ.get('OURS_BINARY', str(Path(TARGET) / 'debug' / 'ours'))

def config(proxy, final='group: choice', groups='', rules='', extra=''):
    """The configuration the dashboard starts with; `groups` adds to its groups, `rules` to its
    rules and `extra` its own sections."""
    return f"""log:
  level: debug
  timestamp: true

inbounds:
  local:
    socks:
      listen: 127.0.0.1:{proxy}

outbounds:
  A:
    direct:
  B:
    direct:

groups:
  choice:
    members: [A, B]
    rank:
      manual:
        default: A
{groups}
route:
  rules:
{rules}    - match:
        domain_suffix: example.org
      to:
        outbound: B
  final:
    {final}
{extra}"""

def port():
    return free_port()

SCHEMA = json.loads((Path(__file__).resolve().parents[2] / 'docs/usage/admin-api.json').read_text())
KINDS = {'object': dict, 'array': list, 'string': str, 'integer': int, 'boolean': bool, 'null': type(None)}

def resolved(part):
    while '$ref' in part:
        target = SCHEMA
        for key in part['$ref'].split('/')[1:]: target = target[key]
        part = target
    return part

def mismatches(value, part, where):
    """Where `value` is not what the schema `part` says. A field it does not name is a mismatch too:
    a client learns of fields from the description."""
    part = resolved(part)
    if 'oneOf' in part:
        tried = [mismatches(value, one, where) for one in part['oneOf']]
        return [] if [] in tried else min(tried, key=len)
    kinds = part.get('type', [])
    kinds = [kinds] if isinstance(kinds, str) else kinds
    if kinds and not any(isinstance(value, KINDS[k]) and (k != 'integer' or not isinstance(value, bool)) for k in kinds):
        return [f'{where}: {json.dumps(value)[:80]} is not {kinds}']
    if 'const' in part and value != part['const'] or 'enum' in part and value not in part['enum']:
        return [f'{where}: {json.dumps(value)[:80]} is not listed']
    if isinstance(value, list):
        return [m for i, item in enumerate(value) for m in mismatches(item, part.get('items', {}), f'{where}[{i}]')]
    if not isinstance(value, dict): return []
    named, more = part.get('properties', {}), part.get('additionalProperties')
    found = [f'{where}: no `{key}`' for key in part.get('required', []) if key not in value]
    for key, item in value.items():
        if key in named: found += mismatches(item, named[key], f'{where}.{key}')
        elif isinstance(more, dict): found += mismatches(item, more, f'{where}.{key}')
        elif named and more is not True: found.append(f'{where}: `{key}` is not described')
    return found

def undescribed(method, endpoint, status, data):
    """How an answer differs from the description of its request in admin-api.json."""
    path = '/' + endpoint.split('?')[0]
    candidates = [path, path.rpartition('/')[0] + '/{action}', '/{module}/{path}']
    ops = next((SCHEMA['paths'][c] for c in candidates if method.lower() in SCHEMA['paths'].get(c, {})), None)
    if ops is None: return [] if status == 404 else [f'{method} {path} is not described']
    # Any request may be refused, whether its own answers say so or not.
    refusal = {'$ref': '#/components/responses/' + ('SignIn' if status == 401 else 'Error')}
    answer = resolved(ops[method.lower()]['responses'].get(str(status), refusal))
    return mismatches(data, answer.get('content', {}).get('application/json', {}).get('schema', {}), f'{method} {path} {status}')

class Fixture(unittest.TestCase):
    # What `config` is called with besides the proxy port.
    config_args = {}
    # Whether the address comes from the command line rather than `admin.listen`.
    flag = True
    # Whether the configuration is given as a directory, which nothing is written back to.
    directory = False
    # Whether the file is read again as soon as it changes.
    watch = False

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='ours-dashboard-')
        cls.path = Path(cls.temp.name) / 'config.yaml'
        cls.admin, cls.proxy, cls.echo = port(), port(), socket.socket()
        cls.echo.bind(('127.0.0.1', 0))
        cls.echo.listen()
        cls.echo_port = cls.echo.getsockname()[1]
        def serve():
            while True:
                try: conn, _ = cls.echo.accept()
                except OSError: return
                def exchange(conn):
                    with conn:
                        while True:
                            try:
                                data = conn.recv(65536)
                                if not data: return
                                conn.sendall(data)
                            except OSError: return
                threading.Thread(target=exchange, args=(conn,), daemon=True).start()
        threading.Thread(target=serve, daemon=True).start()
        cls.base = config(cls.proxy, **cls.config_args)
        if not cls.flag: cls.base += f'\nadmin:\n  listen: 127.0.0.1:{cls.admin}\n'
        cls.path.write_text('# written by hand\n'+cls.base)
        cls.log = open(Path(cls.temp.name) / 'process.log', 'w+')
        # Under systemd (a CI runner is a service) ours keeps the token out of the journal.
        env = {key: value for key, value in os.environ.items() if key != 'JOURNAL_STREAM'}
        cls.process = subprocess.Popen([BINARY, 'run', *(['-C', cls.temp.name] if cls.directory else ['-c', str(cls.path)]), *(['--dashboard', f'127.0.0.1:{cls.admin}'] if cls.flag else []), *(['--watch'] if cls.watch else [])], stdout=cls.log, stderr=cls.log, env=env)
        for _ in range(100):
            cls.log.seek(0)
            printed = cls.log.read()
            # With admin.users there is no token: users sign in.
            match = re.search(r'#token=([a-f0-9]{64})|(sign in as one of admin.users)', printed)
            if match:
                cls.token = match[1]
                break
            if cls.process.poll() is not None:
                cls.log.seek(0)
                raise RuntimeError('dashboard process exited: '+cls.log.read())
            time.sleep(.05)
        else: raise RuntimeError('dashboard failed to start; see '+cls.log.name)

    @classmethod
    def tearDownClass(cls):
        cls.process.terminate()
        try: cls.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            cls.process.kill(); cls.process.wait()
        cls.echo.close(); cls.log.close(); cls.temp.cleanup()

    def call(self, endpoint='status', payload=None, headers=None, auth=True, prefix='/api/v1/'):
        client = http.client.HTTPConnection('127.0.0.1', self.admin, timeout=12)
        h = {'Authorization': 'Bearer '+self.token} if auth else {}
        h.update(headers or {})
        body = None if payload is None else json.dumps(payload)
        client.request('GET' if payload is None else 'POST', prefix+endpoint, body=body, headers=h)
        response = client.getresponse(); status = response.status; data = json.loads(response.read()); client.close()
        if prefix == '/api/v1/': self.assertEqual(undescribed('GET' if payload is None else 'POST', endpoint, status, data), [], 'the answer is not as docs/usage/admin-api.json has it')
        return status, data

    def state(self):
        """What the dashboard puts together from the resources."""
        merged = {}
        for resource in ('status', 'config', 'connections', 'groups', 'events', 'subscriptions'):
            status, data = self.call(resource); self.assertEqual(status, 200, (resource, data))
            merged.update(data if isinstance(data, dict) else {resource: data})
        return merged

    def post(self, endpoint, **payload):
        return self.call(endpoint, {'revision': self.state()['revision'], **payload})

    def socks(self):
        conn = socket.create_connection(('127.0.0.1', self.proxy), timeout=3)
        conn.sendall(b'\x05\x01\x00'); self.assertEqual(conn.recv(2), b'\x05\x00')
        conn.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01'+self.echo_port.to_bytes(2, 'big'))
        reply = conn.recv(10); self.assertEqual(reply[1], 0, reply)
        conn.sendall(b'dashboard-payload'); self.assertEqual(conn.recv(128), b'dashboard-payload')
        return conn


class Dashboard(Fixture):
    def test_00_versioned_resources(self):
        status, info = self.call('status'); self.assertEqual(status, 200, info)
        self.assertEqual(info['api'], 1, info); self.assertTrue(info['version'].startswith('ours '), info)
        status, live = self.call('connections'); self.assertEqual(status, 200, live)
        self.assertNotIn('source', live, 'the live resources leave the configuration to /config')
        status, r = self.call('nothing'); self.assertEqual(status, 404, r); self.assertIn('unknown endpoint', r['error'])
        self.assertEqual(self.call('status?x=1')[0], 200, 'a query string on a built-in endpoint')
        client = http.client.HTTPConnection('127.0.0.1', self.admin, timeout=12)
        client.request('GET', '/api/v1/metrics?a=1', headers={'Authorization': 'Bearer '+self.token})
        self.assertEqual(client.getresponse().status, 200, 'metrics with a query string'); client.close()
        status, r = self.call('state', prefix='/api/'); self.assertEqual(status, 404, r); self.assertIn('/api/v1/', r['error'])

    def test_00b_answers_follow_the_published_schema(self):
        schema = SCHEMA
        json_answers = lambda ops: 'application/json' in ops['get']['responses']['200'].get('content', {})
        resources = [path[1:] for path, ops in schema['paths'].items() if 'get' in ops and '{' not in path and not path.startswith('/adblock/') and json_answers(ops)]
        self.assertEqual(sorted(resources), sorted(['status', 'config', 'connections', 'groups', 'outbounds', 'events', 'subscriptions', 'clients', 'disk', 'traffic']))
        with self.socks():
            for resource in resources:
                status, data = self.call(resource); self.assertEqual(status, 200, (resource, data))

    def test_01_auth_host_origin_and_static_csp(self):
        self.assertEqual(self.call(auth=False)[0], 401)
        self.assertEqual(self.call(headers={'Host': 'evil.example'})[0], 403)
        self.assertEqual(self.call(headers={'Origin': 'https://evil.example'})[0], 403)
        # localhost, and another local port as an SSH tunnel forwards it; never a name that only resolves to loopback.
        for host in (f'localhost:{self.admin}', '127.0.0.1:8080', 'localhost:8080', '[::1]:8080'):
            self.assertEqual(self.call(headers={'Host': host})[0], 200, host)
        self.assertEqual(self.call(headers={'Host': '127.0.0.1:8080', 'Origin': 'http://127.0.0.1:8080'})[0], 200)
        self.assertEqual(self.call(headers={'Host': '127.0.0.1:8080', 'Origin': f'http://127.0.0.1:{self.admin}'})[0], 403)
        for host in (f'localhost.evil.example:{self.admin}', f'127.0.0.1.nip.io:{self.admin}'):
            self.assertEqual(self.call(headers={'Host': host})[0], 403, host)
        conn = http.client.HTTPConnection('127.0.0.1', self.admin)
        conn.request('GET', '/', headers={'Host': 'evil.example'}); r = conn.getresponse(); page = r.read().decode()
        self.assertEqual(r.status, 403); self.assertTrue(r.getheader('Content-Type').startswith('text/html'), r.getheader('Content-Type'))
        self.assertIn(f'ssh -L {self.admin}:127.0.0.1:{self.admin} router', page); self.assertNotIn('<script', page); conn.close()
        conn = http.client.HTTPConnection('127.0.0.1', self.admin)
        conn.request('GET', '/', headers={'Host': '<img src=x>'}); page = conn.getresponse().read().decode(); conn.close()
        self.assertNotIn('<img', page)
        conn = http.client.HTTPConnection('127.0.0.1', self.admin)
        conn.request('GET', '/'); r = conn.getresponse()
        self.assertEqual((r.status, r.reason), (200, "OK")); self.assertIn("frame-ancestors 'none'", r.getheader('Content-Security-Policy')); self.assertIn(b'/app.js', r.read()); conn.close()

    def test_favicon_is_served_with_the_dashboard(self):
        client = http.client.HTTPConnection('127.0.0.1', self.admin, timeout=3)
        self.addCleanup(client.close)
        client.request('GET', '/')
        response = client.getresponse()
        self.assertIn(b'<link rel="icon" href="/favicon.svg"', response.read())
        client.request('GET', '/favicon.svg')
        response = client.getresponse()
        self.assertEqual((response.status, response.reason), (200, 'OK'))
        self.assertEqual(response.getheader('Content-Type'), 'image/svg+xml')
        self.assertIn(b'<svg', response.read())
        client.request('GET', '/missing')
        response = client.getresponse()
        self.assertEqual((response.status, response.reason), (404, 'Not Found'))

    def test_01b_graph_hides_runtime_dns_and_global_logging(self):
        state=self.state()
        self.assertIn('log',state['config']['sections'])
        self.assertNotIn('dns',state['config']['sections'])
        ids={node['id'] for node in state['graph']}
        self.assertNotIn('dns',ids)
        self.assertNotIn('log',ids)
        self.assertIn('route',ids)

    def test_02_raw_http_limits_and_smuggling(self):
        for extra, expected in [('Content-Length: 2097153\r\n', 413), ('Content-Length: 0\r\nContent-Length: 1\r\n', 400), ('Transfer-Encoding: chunked\r\n', 400)]:
            with socket.create_connection(('127.0.0.1', self.admin)) as c:
                c.sendall((f'POST /api/v1/preview HTTP/1.1\r\nHost: 127.0.0.1:{self.admin}\r\nAuthorization: Bearer {self.token}\r\n'+extra+'\r\n').encode())
                self.assertIn(f' {expected} '.encode(), c.recv(4096))
        # A body it does not read must not cost the client the answer.
        self.assertEqual(self.call('preview', {'source': '#'*(3<<20)}), (413, {'error': 'configuration exceeds 2 MiB'}))
        self.assertEqual(self.call('preview', {'source': '#'*(3<<19)}, headers={'Authorization': 'Bearer no'})[0], 401)

    def test_03_route_simulation_uses_active_rules(self):
        status, r = self.post('route', inbound='local', destination='www.example.org:443', network='tcp')
        self.assertEqual(status, 200, r); self.assertEqual((r['decision'], r['outbound']), ('outbound', 'B')); self.assertTrue(r['trace'][0]['matched'])
        status, r = self.post('route', inbound='local', destination='zzz.test:443', network='tcp')
        self.assertEqual(status, 200, r); self.assertEqual((r['decision'], r['outbound'], r['method']), ('default', 'choice', ''))
        self.assertEqual(self.post('route', inbound='missing', destination='example.org:443')[0], 400)
        status, r = self.post('route', inbound='local', destination='example.org'); self.assertEqual((status, r['error']), (400, 'destination without a port: example.org'))
        rules = """    - match:
        source_ip_cidr: 10.0.0.41
      to:
        outbound: A
    - match:
        auth_user: alice
      to: block
"""
        status, r = self.post('apply', source=config(self.proxy, rules=rules)); self.assertEqual(status, 200, r)
        try:
            for source, user, decision in (('10.0.0.41', '', 'outbound'), ('10.0.0.41:5000', '', 'outbound'), ('10.0.0.42', '', 'default'), ('2001:db8::1', 'alice', 'reject')):
                status, r = self.post('route', inbound='local', destination='zzz.test:443', source=source, user=user)
                self.assertEqual((status, r.get('decision')), (200, decision), (source, user, r))
            for protocol in ('tls', 'http', 'quic', 'dns', 'stun', 'bittorrent', 'dtls', 'ssh', 'rdp', 'ntp'):
                status, r = self.post('route', inbound='local', destination='8.8.8.8:6881', network='udp', protocol=protocol); self.assertEqual(status, 200, (protocol, r))
        finally:
            self.assertEqual(self.post('rollback')[0], 200)

    def test_04_object_edits_keep_the_rest_of_the_yaml(self):
        state = self.state(); source = state['source']
        self.assertEqual(state['objects']['outbound[A]']['path'], 'outbounds.A')
        self.assertEqual(state['objects']['route.rules[0]']['text'], 'match:\n  domain_suffix: example.org\nto:\n  outbound: B')
        status, r = self.post('edit', source=source, id='outbound[A]', text='direct:\ndial:\n  fwmark: 7\n')
        self.assertEqual(status, 200, r); self.assertIn('# written by hand', r['source']); self.assertIn('timestamp', r['source'])
        self.assertIn('  A:\n    direct:\n    dial:\n      fwmark: 7\n  B:', r['source'])
        self.assertEqual(self.state()['source'], source, 'editing must not change active config')
        status, r = self.post('edit', source=source, id='outbound[A]', text='direct:\nunknown: 1\n')
        self.assertEqual(status, 400, r); self.assertIn('one protocol block expected', r['error'])
        self.assertEqual(self.post('edit', source=source, id='outbound[missing]', text='direct:')[0], 400)
        two = source.replace('  rules:\n', '  rules:\n    # the second\n    - match:\n        port: 853\n      to: block\n', 1)
        status, r = self.post('move', source=two, id='route.rules[0]', before='')
        self.assertEqual(status, 200, r)
        self.assertIn('outbound: B\n    # the second\n    - match:\n        port: 853\n      to: block\n  final:', r['source'])

    def test_05_preview_apply_live_trace_and_rollback(self):
        with self.socks() as c:
            for _ in range(30):
                active = [x for x in self.state()['connections'] if not x['closed']]
                if active and active[0]['up'] >= 17: break
                time.sleep(.05)
            record = active[0]
            self.assertEqual(record['chain'], ['choice', 'A']); self.assertGreaterEqual(record['up'], 17); self.assertTrue(record['trace'])
            source = self.state()['source']; changed = config(self.proxy, final='outbound: B')
            status, p = self.post('preview', source=changed)
            self.assertEqual(status, 200, p); self.assertEqual(p['impact']['closed'], 1, p); self.assertEqual(self.state()['source'], source)
            self.assertIn({'id': 'route', 'change': 'updated', 'causes': []}, p['changes'])
            status, result = self.post('apply', source=changed); self.assertEqual(status, 200, result); self.assertEqual(result['closed'], 1)
            self.assertEqual(c.recv(1), b'', 'reload must actually close the affected TCP connection')
        status, r = self.post('rollback'); self.assertEqual(status, 200, r); self.assertEqual(self.state()['config']['sections']['route']['final'], 'choice')
        self.assertTrue(any(x['closed'] for x in self.state()['connections']))

    def test_06_validation_and_stale_revisions_leave_active_config(self):
        old = self.state()
        self.assertEqual(self.post('apply', source='{broken')[0], 400)
        bad = self.base.replace('group: choice', 'group: missing')
        status, r = self.post('preview', source=bad); self.assertEqual(status, 400, r); self.assertIn('no group `missing`', r['error'] if 'error' in r else json.dumps(r))
        # What only applying used to refuse is told with its place as well.
        line = self.base.split('level: debug')[0].count('\n') + 1
        for endpoint in ('preview', 'apply'):
            status, r = self.post(endpoint, source=self.base.replace('level: debug', 'level: infoo')); self.assertEqual(status, 400, r); self.assertTrue(r['error'].startswith(f'{line}:') and 'log.level: unknown level `infoo`' in r['error'], r)
        self.assertEqual(self.post('preview', source='{"outbounds": [{"type": "direct", "tag": "A"}]}')[0], 400, 'sing-box JSON is not a configuration')
        self.assertEqual(self.state()['revision'], old['revision'])
        self.assertEqual(self.call('apply', {'revision': '0', 'source': '{}'}), (409, {'error': 'conflict: running configuration changed; refresh before applying'}))

    def test_07_selector_and_close(self):
        self.assertEqual(self.post('select', group='choice', member='B')[0], 200)
        self.assertEqual(self.state()['groups'][0]['tcp'], 'B')
        self.assertEqual(self.post('select', group='choice', member='missing')[0], 400)
        with self.socks() as conn:
            record = next(c for c in self.state()['connections'] if not c['closed'])
            self.assertEqual(record['chain'][-1], 'B'); self.assertEqual(record['state'], 'active')
            self.assertEqual(self.post('close', id=record['id'])[0], 200); self.assertEqual(conn.recv(1), b'')
        closed = next(c for c in self.state()['connections'] if c['id'] == record['id'])
        self.assertEqual((closed['state'], closed['reason']), ('closed', 'dashboard'))
        self.assertEqual(self.post('select', group='choice', member='A')[0], 200)

    def test_08_persist_conflict_and_external_reload(self):
        old = self.path.read_text(); self.path.write_text(old+'\n# external change\n')
        self.assertEqual(self.post('save'), (409, {'error': 'conflict: file changed on disk; refusing to overwrite'})); self.assertIn('external change', self.path.read_text())
        self.process.send_signal(signal.SIGHUP)
        for _ in range(50):
            if 'external change' in self.state()['source']: break
            time.sleep(.05)
        else: self.fail('signal reload was not reflected in dashboard')
        self.path.chmod(0o640)
        self.path.rename(self.path.with_name('away'))
        try: status, r = self.post('save')
        finally: self.path.with_name('away').rename(self.path)
        self.assertEqual(status, 400, r); self.assertTrue(r['error'].startswith(f'write {self.path}: No such file'), r)
        self.assertEqual(self.post('save')[0], 200)
        self.assertEqual(self.path.read_text(), self.state()['source'])
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)

    def events(self, text):
        return [e for e in self.call('events')[1] if text in e['message']]

    def test_08b_save_keeps_a_copy_no_more_open_than_the_file(self):
        written, copy = self.path.read_text(), self.path.with_name('config.yaml.bak')
        self.assertEqual(self.post('save')[1], {'saved': True, 'backup': None}, 'the file holds what runs')
        changed = self.state()['source'] + '# saved\n'
        self.assertEqual(self.post('apply', source=changed)[0], 200)
        copy.unlink(missing_ok=True); copy.mkdir()
        status, r = self.post('save'); self.assertEqual(status, 400, r); self.assertTrue(r['error'].startswith(f'write {copy}: '), r)
        self.assertEqual(self.path.read_text(), written, 'the file without a copy of it')
        copy.rmdir(); copy.write_text('older'); copy.chmod(0o644); self.path.chmod(0o600)
        status, r = self.post('save'); self.assertEqual((status, r), (200, {'saved': True, 'backup': 'config.yaml.bak'}))
        self.assertEqual((copy.read_text(), copy.stat().st_mode & 0o777), (written, 0o600)); self.assertEqual(self.path.read_text(), changed)
        self.assertEqual(self.post('apply', source=written)[0], 200)
        if os.geteuid() != 0:
            self.path.parent.chmod(0o500)
            try: status, r = self.post('save')
            finally: self.path.parent.chmod(0o700)
            self.assertEqual((status, r['error']), (400, f'write {copy}: permission denied'))
        self.assertEqual(self.post('save')[0], 200)

    def test_08c_the_file_is_read_again_and_its_error_told(self):
        written = self.path.read_text(); self.assertIsNone(self.call()[1]['file_error'])
        broken = written.replace('level: debug', 'lvel: debug'); line = broken.split('lvel')[0].count('\n') + 1
        self.path.write_text(broken)
        for ask in (lambda: self.post('reload'), lambda: self.process.send_signal(signal.SIGHUP)):
            answer = ask()
            if answer: self.assertEqual(answer[0], 400, answer); self.assertTrue(answer[1]['error'].startswith(f'{line}:3: '), answer)
            for _ in range(50):
                error = self.call()[1]['file_error']
                if error: break
                time.sleep(.05)
            self.assertEqual((error['path'], error['line'], error['column']), (str(self.path), line, 3)); self.assertTrue(error['message'].startswith('unknown field `lvel`'), error)
            self.assertEqual(self.post('save')[0], 409)
            status, r = self.call('disk'); self.assertEqual((status, r), (200, {'file': broken, 'path': str(self.path)}))
            # A build error, which names what it is about, is placed as well.
            self.path.write_text(written + '# mine\n')
            status, r = self.post('reload'); self.assertEqual(status, 200, r); self.assertIn('closed', r)
            state = self.call()[1]; self.assertEqual((state['file_error'], state['saved']), (None, True), state)
            self.assertEqual(self.state()['source'], written + '# mine\n')
            self.path.write_text(broken)
        self.path.write_text(written); self.assertEqual(self.post('reload')[0], 200)
        self.assertEqual(self.call('reload', {'revision': '0'})[0], 409)

    def test_09_event_history_and_exportable_unexposed_values(self):
        self.assertEqual(self.post('apply', source=self.state()['source'])[0], 200)
        state = self.state(); self.assertLessEqual(len(state['events']), 256)
        self.assertTrue(any('dashboard' in e['message'] for e in state['events']))
        self.assertFalse([e for e in state['events'] if 'message=' in e['message']])
        self.assertTrue(all(abs(e['time_ms'] / 1000 - time.time()) < 600 for e in state['events']), state['events'][:3])
        self.assertTrue(state['config']['sections']['log']['timestamp'])

    def test_10_udp_observation_preserves_datagram_and_counts_both_ways(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as target:
            target.bind(('127.0.0.1',0)); target.settimeout(3)
            def echo_once():
                payload, peer=target.recvfrom(65535); target.sendto(payload,peer)
            job=threading.Thread(target=echo_once,daemon=True);job.start()
            with socket.create_connection(('127.0.0.1',self.proxy),timeout=3) as control:
                control.sendall(b'\x05\x01\x00');self.assertEqual(control.recv(2),b'\x05\x00')
                control.sendall(b'\x05\x03\x00\x01'+bytes(6))
                reply=control.recv(10);self.assertEqual(reply[:4],b'\x05\x00\x00\x01')
                host=socket.inet_ntoa(reply[4:8]);host='127.0.0.1' if host=='0.0.0.0' else host
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
                    udp.settimeout(3);payload=bytes(range(256))*4
                    header=b'\x00\x00\x00\x01\x7f\x00\x00\x01'+target.getsockname()[1].to_bytes(2,'big')
                    udp.sendto(header+payload,(host,int.from_bytes(reply[8:10],'big')))
                    data,_=udp.recvfrom(65535);self.assertEqual(data[10:],payload)
                    for _ in range(30):
                        records=[c for c in self.state()['connections'] if c['network']=='udp']
                        if records and records[0]['down']>=len(payload):break
                        time.sleep(.05)
                    self.assertTrue(records);self.assertGreaterEqual(records[0]['up'],len(payload));self.assertGreaterEqual(records[0]['down'],len(payload));self.assertTrue(records[0]['trace'])
            job.join(timeout=3)

    def test_11_group_probe_uses_real_http_checks(self):
        from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
        class Health(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(204);self.send_header('Content-Length','0');self.end_headers()
            def log_message(self,*args):pass
        server=ThreadingHTTPServer(('127.0.0.1',0),Health)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            probe=f"  probe:\n    members: [A, B]\n    rank:\n      delay:\n        pick: 2\n        probe:\n          url: http://127.0.0.1:{server.server_port}/\n          interval: 1m\n"
            status,r=self.post('apply',source=config(self.proxy,groups=probe));self.assertEqual(status,200,r)
            status,r=self.post('probe',group='probe');self.assertEqual(status,200,r)
            group=next(g for g in self.state()['groups'] if g['tag']=='probe')
            self.assertEqual({d['tag'] for d in group['delays']},{'A','B'})
            self.assertTrue(all(d['ms'] is not None for d in group['delays']),group)
            self.assertEqual(sorted(group['chosen']['tcp']),['A','B'],group)
            self.assertEqual(group['tcp'],group['chosen']['tcp'][0],group)
            self.assertEqual(self.post('rollback')[0],200)
        finally:
            server.shutdown();server.server_close();thread.join(timeout=3)

    def test_11b_a_probe_does_not_hold_the_api(self):
        from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
        class Slow(BaseHTTPRequestHandler):
            def do_HEAD(self):
                time.sleep(3);self.send_response(204);self.send_header('Content-Length','0');self.end_headers()
            def log_message(self,*args):pass
        server=ThreadingHTTPServer(('127.0.0.1',0),Slow)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            probe=f"  slow:\n    members: [A]\n    rank:\n      delay:\n        probe:\n          url: http://127.0.0.1:{server.server_port}/\n          interval: 10m\n"
            status,r=self.post('apply',source=config(self.proxy,groups=probe));self.assertEqual(status,200,r)
            probed={}
            job=threading.Thread(target=lambda:probed.update(result=self.post('probe',group='slow')),daemon=True);job.start()
            time.sleep(.5)
            started=time.monotonic();status,r=self.call('status');elapsed=time.monotonic()-started
            self.assertEqual(status,200,r);self.assertLess(elapsed,1,f'status took {elapsed:.2f}s while a probe ran')
            job.join(timeout=12);self.assertEqual(probed['result'][0],200,probed)
            self.assertEqual(self.post('rollback')[0],200)
        finally:
            server.shutdown();server.server_close();thread.join(timeout=3)

    def test_11c_a_client_may_stop_waiting_for_a_probe(self):
        with socket.socket() as silent:
            silent.bind(('127.0.0.1', 0)); silent.listen()
            probe = f"  silent:\n    members: [A]\n    rank:\n      delay:\n        probe:\n          url: http://127.0.0.1:{silent.getsockname()[1]}/\n          interval: 10m\n"
            status, r = self.post('apply', source=config(self.proxy, groups=probe)); self.assertEqual(status, 200, r)
            started = time.monotonic(); answer = self.call('probe', {'group': 'silent', 'wait_ms': 300})
            self.assertEqual(answer, (200, {'checked': False})); self.assertLess(time.monotonic() - started, 3)
            for wait in (99, 8001, '300'): self.assertEqual(self.call('probe', {'group': 'silent', 'wait_ms': wait}), (400, {'error': 'wait_ms: expected 100 to 8000'}))
            self.assertEqual(self.call('probe', {'group': 'silent'})[0], 400, 'without `wait_ms` the revision is checked')
            self.assertEqual(self.post('rollback')[0], 200)

    def test_12_client_links_need_the_token(self):
        self.assertEqual(self.call('clients', auth=False)[0], 401)
        self.assertEqual(self.call('clients/export', {'tag': ''}, auth=False)[0], 401)
        vless = f"inbounds:\n  links:\n    vless:\n      listen: 127.0.0.1:{port()}\n      users:\n        - name: u\n          uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n"
        status, r = self.post('apply', source=config(self.proxy).replace('inbounds:\n', vless, 1)); self.assertEqual(status, 200, r)
        try:
            status, listed = self.call('clients'); self.assertEqual(status, 200, listed)
            self.assertEqual([(e['tag'], [c['name'] for c in e['clients']]) for e in listed], [('links', ['u'])])
            status, r = self.call('clients/export', {'tag': 'links', 'host': 'proxy.example.com'}); self.assertEqual(status, 200, r)
            self.assertTrue(r['links'][0]['link'].startswith('vless://b831381d-6324-4d53-ad4f-8cda48b30811@proxy.example.com:'), r)
            self.assertTrue(r['links'][0]['qr'].startswith('<svg'), r)
            status, r = self.call('clients/add', {'tag': 'links'}); self.assertEqual(status, 400, r)
        finally:
            self.assertEqual(self.post('rollback')[0], 200)

    def test_12b_a_client_change_tells_why_it_is_not_saved(self):
        first, written = self.state()['source'], self.path.read_text()
        vless = f"inbounds:\n  links:\n    vless:\n      listen: 127.0.0.1:{port()}\n      users:\n        - name: u\n          uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n"
        status, r = self.post('apply', source=first.replace('inbounds:\n', vless, 1)); self.assertEqual(status, 200, r)
        add = lambda name: self.call('clients/add', {'tag': 'links', 'name': name, 'host': '192.0.2.1'})
        try:
            status, r = add('one'); self.assertEqual((status, r['saved']), (200, False), r)
            self.assertTrue(r['warnings'][0].startswith('not saved: the running configuration has changes'), r)
            self.path.write_text(written + '# mine\n')
            for name in ('two', 'three'):
                status, r = add(name); self.assertEqual((status, r['saved']), (200, False), r)
                self.assertTrue(r['warnings'][0].startswith('not saved: conflict: file changed on disk'), r)
        finally:
            self.path.write_text(written)
            self.assertEqual(self.post('apply', source=first)[0], 200)

    def test_13_adblock_is_added_through_the_draft_and_served_by_its_module(self):
        self.assertNotIn('adblock', self.state()['modules'])
        source = self.state()['source']
        status, r = self.post('draft', source=source, op='append', path='adblock.rules', value="'||ads.example^'")
        self.assertEqual(status, 200, r); self.assertTrue(r['source'].startswith(source.rstrip()), r['source'])
        status, r = self.post('apply', source=r['source']); self.assertEqual(status, 200, r)
        self.assertIn('adblock', self.state()['modules'])
        status, s = self.call('adblock/status'); self.assertEqual(status, 200, s); self.assertEqual((s['rules'], s['active'], s['no_dns']), (1, False, True))
        status, c = self.post('adblock/check', domain='x.ads.example'); self.assertEqual((c['result'], c['rule'], c['list']), ('blocked', '||ads.example^', 'rules'), c)
        self.assertEqual(self.state()['adblock'], {key: s[key] for key in ('enabled', 'active', 'no_dns', 'stopped', 'paused_until', 'loaded', 'total')})
        status, s = self.post('adblock/pause', minutes=5); self.assertEqual((status, self.state()['adblock']['paused_until']), (200, s['paused_until']), s); self.assertTrue(s['paused_until'])
        status, r = self.post('draft', source=self.state()['source'], op='set', path='adblock.enabled', value='false')
        self.assertIn('rules:\n    - \'||ads.example^\'\n  enabled: false', r['source'])
        self.assertEqual(self.call('adblock/missing')[0], 404)
        self.assertEqual(self.post('rollback')[0], 200)
        self.assertNotIn('adblock', self.state()['modules'])

    def test_14_a_draft_takes_several_edits_and_names_places(self):
        source = self.state()['source'] + "adblock:\n  # mine\n  rules: ['||a.example^'] # one\n  lists:\n    big: https://lists.example.org/big.txt\n"
        status, r = self.post('draft', source=source, steps=[
            {'op': 'append', 'path': 'route.rules', 'index': 0, 'value': {'match': {'domain_suffix': 'example.net'}, 'to': 'block'}},
            {'op': 'append', 'path': ['adblock', 'rules'], 'value': '||b.example^'.join("''")},
            {'op': 'set', 'path': ['adblock', 'lists', 'big', 'enabled'], 'short': 'url', 'value': False},
            {'op': 'remove', 'path': ['adblock', 'rules', 0]}])
        self.assertEqual(status, 200, r)
        self.assertEqual(r['source'], source.replace("  rules:\n    - match", "  rules:\n    - match:\n        domain_suffix: example.net\n      to: block\n    - match", 1).replace("['||a.example^'] # one", "# one\n    - '||b.example^'").replace('big: https', 'big:\n      url: https') + '      enabled: false\n')
        status, r = self.post('locate', source=r['source'], path=['adblock', 'lists', 'big']); self.assertEqual((status, r['column']), (200, 5), r)
        self.assertEqual(self.call('locate', {'source': source, 'path': 'outbounds.B'})[1], {'line': source.split('\n  B:')[0].count('\n') + 2, 'column': 3})
        self.assertEqual(self.call('locate', {'source': source, 'path': 'outbounds.C'})[0], 400)
        status, r = self.call('locate', {'source': 'a: [', 'path': 'a'}); self.assertEqual(status, 400); self.assertRegex(r['error'], r'^1:\d+: ')
        for steps, expected in (([{'op': 'remove', 'path': 'adblock.rules'}, {'op': 'set', 'path': 'adblock.lists.big.enabled', 'value': True}], 'steps[1]: '),
                                ([{'op': 'set', 'path': 'log.lvel', 'value': 'info'}], 'unknown field `lvel`'),
                                ([{'op': 'set', 'path': 'log.level', 'value': '${OURS_SECRET}'}], 'OURS_SECRET'), ([{}] * 101, 'at most 100')):
            status, r = self.post('draft', source=source, steps=steps); self.assertEqual(status, 400, r); self.assertIn(expected, r['error'])
        status, r = self.post('draft', source='log: [', steps=[{'op': 'set', 'path': 'log.level', 'value': 'info'}]); self.assertEqual(status, 400); self.assertRegex(r['error'], r'^1:\d+: ')
        self.assertEqual(self.call('draft', {'revision': '0', 'source': source, 'steps': []})[0], 409)
        status, r = self.call('generate', {'for': 'reality'}); self.assertEqual((status, sorted(r)), (200, ['private_key', 'public_key', 'short_id', 'uuid']), r)
        self.assertEqual(self.call('generate', {'for': 'tls'}), (400, {'error': 'generate: expected reality'}))

    def test_15_a_dns_query_is_explained_without_asking(self):
        self.assertEqual(self.post('dns', name='a.example', type='A'), (400, {'error': 'there is no dns section'}))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as asked:
            asked.bind(('127.0.0.1', 0)); asked.settimeout(.2); at = f'127.0.0.1:{asked.getsockname()[1]}'
            source = config(self.proxy) + f"""
dns:
  listen: 127.0.0.1:{port()}
  upstreams:
    isp: {{udp: '{at}'}}
    raw: {{udp: '{at}', skip_adblock: true}}
  rules:
    - match:
        domain_suffix: refused.example
      to: block
    - match:
        source_ip_cidr: 10.0.0.41
      to: {{upstream: raw}}
    - match:
        inbound: dns
        domain: here.example
      to: {{upstream: isp, skip_adblock: true}}
  final: {{upstream: isp}}
adblock:
  rules: ['||ads.example^']
"""
            status, r = self.post('apply', source=source); self.assertEqual(status, 200, r)
            try:
                for name, source, rule, upstream, blocked in (
                        ('WWW.Refused.example.', '', 0, None, ('not_filtered', None)), ('a.example', '10.0.0.41', 1, 'raw', ('not_checked', 'skip_adblock')),
                        ('here.example', '10.0.0.7', 2, 'isp', ('not_checked', 'skip_adblock')), ('x.ads.example', '10.0.0.7', None, 'isp', ('blocked', None))):
                    status, r = self.post('dns', name=name, type='A', source=source); self.assertEqual(status, 200, r)
                    self.assertEqual((r['name'], r['type'], r['rule'] and r['rule']['index'], r['upstream']), (name.lower().rstrip('.'), 'A', rule, upstream), r)
                    if blocked[0] != 'not_filtered': self.assertEqual((r['adblock']['result'], r['adblock'].get('reason')), blocked, r)
                    if rule == 0: self.assertEqual(r['rule']['action'], 'reject', r)
                    self.assertEqual(len(r['trace']), 3 if rule is None else rule + 1)
                self.assertEqual(self.post('dns', name='a.example', type='NOPE'), (400, {'error': 'unknown query type: NOPE'}))
                with self.assertRaises(TimeoutError, msg='an upstream was asked'): asked.recv(512)
            finally:
                self.assertEqual(self.post('rollback')[0], 200)

    def test_16_answers_are_compressed_for_who_asks(self):
        import gzip
        def config_of(headers):
            client = http.client.HTTPConnection('127.0.0.1', self.admin, timeout=12)
            client.request('GET', '/api/v1/config', headers={'Authorization': 'Bearer '+self.token, 'Accept-Encoding': 'identity', **headers} if headers is not None else {'Authorization': 'Bearer '+self.token})
            response = client.getresponse(); body = response.read(); client.close()
            return response.getheader('Content-Encoding'), response.getheader('Vary'), body
        plain = config_of({}); packed = config_of({'Accept-Encoding': 'gzip, br'})
        self.assertEqual((plain[:2], packed[:2]), ((None, 'Accept-Encoding'), ('gzip', 'Accept-Encoding')))
        self.assertEqual(gzip.decompress(packed[2]), plain[2]); self.assertLess(len(packed[2]), len(plain[2]) / 2)
        # http.client asks for `identity` itself; a request without the header at all is not compressed either.
        with socket.create_connection(('127.0.0.1', self.admin)) as c:
            c.sendall(f'GET /api/v1/config HTTP/1.1\r\nHost: 127.0.0.1:{self.admin}\r\nAuthorization: Bearer {self.token}\r\n\r\n'.encode())
            raw = b''
            while part := c.recv(65536): raw += part
        self.assertEqual(raw.split(b'\r\n\r\n', 1)[1], plain[2])

    def test_17_people_are_named_before_and_after(self):
        users = lambda *names: ''.join(f"        - username: {n}\n          password: '{p}'\n" for n, p in names)
        with_users = lambda *names: config(self.proxy).replace(f'      listen: 127.0.0.1:{self.proxy}\n', f'      listen: 127.0.0.1:{self.proxy}\n      users:\n{users(*names)}')
        status, r = self.post('apply', source=with_users(('alice', 'a'), ('bob', 'b'))); self.assertEqual(status, 200, r)
        def connect(name, password):
            conn = socket.create_connection(('127.0.0.1', self.proxy), timeout=3)
            conn.sendall(b'\x05\x01\x02'); self.assertEqual(conn.recv(2), b'\x05\x02')
            conn.sendall(bytes([1, len(name)]) + name.encode() + bytes([len(password)]) + password.encode()); self.assertEqual(conn.recv(2), b'\x01\x00')
            conn.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01'+self.echo_port.to_bytes(2, 'big')); self.assertEqual(conn.recv(10)[1], 0)
            conn.sendall(b'x'); self.assertEqual(conn.recv(1), b'x')
            return conn
        try:
            with connect('alice', 'a') as a1, connect('alice', 'a') as a2, connect('bob', 'b') as b:
                live = [c for c in self.call('connections')[1]['connections'] if not c['closed']]
                self.assertEqual(sorted(c['user'] for c in live), ['alice', 'alice', 'bob'])
                status, r = self.post('preview', source=with_users(('alice', 'new'), ('carol', 'c'))); self.assertEqual(status, 200, r)
                person = lambda name, **more: {'tag': 'local', 'name': name, 'type': 'socks', **more}
                self.assertEqual(r['people'], {'added': [person('carol')], 'removed': [person('bob')], 'cut': [person('alice', sessions=2), person('bob', sessions=1)]})
                self.assertIsNone(r['admin'])
                # A user without a name goes by the place, a peer without one by its key.
                key = 'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg='
                more = with_users(('alice', 'a'), ('bob', 'b')).replace('inbounds:\n', f"inbounds:\n  extra:\n    vless:\n      listen: 127.0.0.1:{port()}\n      users:\n        - uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n", 1) + f"""
endpoints:
  wg:
    wireguard:
      mode: userspace
      private_key: yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
      address: 10.77.0.1/24
      peers:
        - public_key: {key}
          allowed_ips: 10.77.0.3/32
"""
                status, r = self.post('preview', source=more); self.assertEqual(status, 200, r)
                self.assertEqual(r['people'], {'added': [{'tag': 'extra', 'name': 'user1', 'type': 'vless'}, {'tag': 'wg', 'name': key, 'type': 'wireguard'}], 'removed': [], 'cut': []})
                ids = [c['id'] for c in live if c['user'] == 'alice']
                self.assertEqual(self.call('close', {'ids': [*ids, '999999']}), (200, {'closed': 2}))
                self.assertEqual((a1.recv(1), a2.recv(1)), (b'', b'')); b.sendall(b'y'); self.assertEqual(b.recv(1), b'y')
                self.assertEqual(self.call('close', {'ids': ids}), (200, {'closed': 0}))
                self.assertEqual(self.call('close', {'ids': ['1'] * 4097}), (400, {'error': 'ids: at most 4096'}))
                self.assertEqual(self.call('close', {'ids': ['x']})[0], 400)
                self.assertEqual(self.post('close', id=ids[0]), (400, {'error': 'connection already closed'}))
        finally:
            self.assertEqual(self.post('rollback')[0], 200)

    def test_18_a_sign_in_that_changes_is_shown_first(self):
        base = config(self.proxy); secret = password_hash('secret')
        admin = lambda listen, *names: base + f'\nadmin:\n  listen: {listen}\n' + ''.join(('  users:\n' if i == 0 else '') + f'    - username: {n}\n      password_hash: "{h}"\n' for i, (n, h) in enumerate(names))
        here = f'127.0.0.1:{self.admin}'
        self.assertIsNone(self.post('preview', source=admin('127.0.0.1:1'))[1]['admin'], '`--dashboard` keeps the address')
        status, r = self.post('preview', source=admin('127.0.0.1:1', ('me', secret))); self.assertEqual(status, 200, r)
        self.assertEqual(r['admin'], {'from': {'listen': here, 'users': []}, 'to': {'listen': here, 'users': [{'username': 'me', 'role': 'admin', 'renewed': False}]}})
        self.assertNotIn(secret, json.dumps(r['admin'])); self.assertEqual(self.call()[1]['admin'], {'mode': 'token', 'listen': here})


def password_hash(password):
    return subprocess.run([BINARY, 'generate', 'password-hash'], input=password+'\n', capture_output=True, text=True, check=True).stdout.strip()


class FromDirectory(Fixture):
    """A configuration nothing is written back to."""
    directory = True

    def test_there_is_no_file_to_save_to(self):
        nowhere = (400, {'error': 'nowhere to save: the configuration came from several files or stdin'})
        self.assertFalse(self.call()[1]['can_save'])
        for answer in (self.post('save'), self.post('reload'), self.call('disk')): self.assertEqual(answer, nowhere)
        self.path.write_text('log: [')
        self.process.send_signal(signal.SIGHUP)
        for _ in range(50):
            error = self.call()[1]['file_error']
            if error: break
            time.sleep(.05)
        self.assertEqual((error['path'], error['line']), (str(self.path), 1), error)


class Watched(Fixture):
    """A file read again by itself."""
    watch = True

    def test_an_error_goes_when_the_file_is_mended(self):
        def wait(broken):
            for _ in range(100):
                state = self.call()[1]
                if bool(state['file_error']) == broken: return state
                time.sleep(.05)
            self.fail(f'file_error is {state["file_error"]}')
        def write(text):
            # At once: a file read while it is empty is another configuration.
            new = self.path.with_name('new'); new.write_text(text); new.rename(self.path)
        written, revision = self.path.read_text(), self.call()[1]['revision']
        write('log: ['); self.assertEqual(wait(True)['file_error']['line'], 1)
        write(written); self.assertEqual(wait(False)['revision'], revision, 'what runs is read again')
        # A file that is not there is an error of the file as well.
        self.path.rename(self.path.with_name('away'))
        try: status, r = self.post('reload')
        finally: self.path.with_name('away').rename(self.path)
        self.assertEqual(status, 400, r); self.assertTrue(r['error'].startswith(f'read {self.path}: '), r)
        self.assertEqual(self.post('reload')[0], 200); self.assertIsNone(self.call()[1]['file_error'])


class Trial(Fixture):
    """An apply that waits to be confirmed, on an address the configuration sets."""
    flag = False

    def sign_in(self, at, credentials):
        import base64
        client = http.client.HTTPConnection('127.0.0.1', at, timeout=12)
        client.request('POST', '/api/v1/session', '{}', {'Authorization': 'Basic '+base64.b64encode(credentials.encode()).decode(), 'X-Ours-Page': '1'})
        response = client.getresponse(); data = json.loads(response.read()); client.close()
        self.assertEqual(response.status, 200, data)
        return data['token']

    def at(self, port, token, endpoint='status', payload=None):
        client = http.client.HTTPConnection('127.0.0.1', port, timeout=12)
        try:
            client.request('GET' if payload is None else 'POST', '/api/v1/'+endpoint, None if payload is None else json.dumps(payload), {'Authorization': 'Bearer '+token})
            response = client.getresponse()
            return response.status, json.loads(response.read())
        except OSError: return None, None
        finally: client.close()

    def test_an_apply_is_kept_when_confirmed_saved_or_followed(self):
        first = self.state()['source']
        for confirm in (9, 601, '60', 10.5): self.assertEqual(self.post('apply', source=first, confirm=confirm), (400, {'error': 'confirm: expected 10 to 600 seconds'}))
        self.assertEqual(self.call('confirm', {}), (200, {'confirmed': False}))
        for number, end in enumerate((lambda: self.assertEqual(self.call('confirm', {}), (200, {'confirmed': True})), lambda: self.assertEqual(self.post('save')[0], 200),
                    lambda: self.assertEqual(self.post('apply', source=first)[0], 200), lambda: self.assertEqual(self.post('rollback')[0], 200))):
            status, r = self.post('apply', source=first+f'# {number}\n', confirm=600); self.assertEqual(status, 200, r)
            self.assertAlmostEqual(r['confirm']['until_ms'] / 1000, time.time() + 600, delta=10)
            self.assertEqual(self.call()[1]['confirm'], r['confirm'])
            end(); self.assertIsNone(self.call()[1]['confirm'], number)
        self.assertEqual(self.post('apply', source=first)[0], 200); self.post('save')

    def test_an_apply_nobody_confirms_gives_the_sign_in_back(self):
        users = lambda listen, password: config(self.proxy) + f'\nadmin:\n  listen: 127.0.0.1:{listen}\n  users:\n    - username: me\n      password_hash: "{password}"\n'
        old, new, moved = password_hash('old'), password_hash('new'), port()
        first = self.state()['source']; before = users(self.admin, old)
        status, r = self.post('apply', source=before); self.assertEqual(status, 200, r)
        session = self.sign_in(self.admin, 'me:old')
        status, state = self.at(self.admin, session); self.assertEqual((status, state['admin']['mode']), (200, 'users'))
        status, r = self.at(self.admin, session, 'preview', {'revision': state['revision'], 'source': users(moved, new)}); self.assertEqual(status, 200, r)
        self.assertEqual((r['admin']['to']['listen'], r['admin']['to']['users'][0]['renewed']), (f'127.0.0.1:{moved}', True), r['admin'])
        status, r = self.at(self.admin, session, 'apply', {'revision': state['revision'], 'source': users(moved, new), 'confirm': 10}); self.assertEqual(status, 200, r)
        for _ in range(40):
            if self.at(moved, session)[0] == 401: break
            time.sleep(.05)
        self.assertEqual((self.at(moved, session)[0], self.at(self.admin, session)[0]), (401, None), 'the old address and password still work')
        self.assertEqual(self.at(moved, self.sign_in(moved, 'me:new'))[0], 200)
        for _ in range(300):
            if self.at(self.admin, session)[0] == 200: break
            time.sleep(.05)
        else: self.fail('the previous version did not come back')
        status, state = self.at(self.admin, session, 'config'); self.assertEqual(state['source'], before)
        self.assertEqual(self.at(self.admin, session)[1]['confirm'], None); self.assertIsNone(self.at(moved, session)[0])
        self.assertTrue([e for e in self.at(self.admin, session, 'events')[1] if (e['level'], e['message']) == ('WARN', 'the applied version was not confirmed: the previous one is back')])
        # Without users the token of the run is taken again, the same as before.
        status, r = self.at(self.admin, session, 'apply', {'revision': state['revision'], 'source': first}); self.assertEqual(status, 200, r)
        for _ in range(40):
            if self.call()[0] == 200: break
            time.sleep(.05)
        self.assertEqual(self.call()[0], 200)

    def test_a_dashboard_a_restart_would_turn_off_is_told(self):
        here = f'127.0.0.1:{self.admin}'
        for source in (config(self.proxy), config(self.proxy) + '\nadmin: {}\n'):
            status, r = self.post('preview', source=source); self.assertEqual(status, 200, r)
            self.assertEqual(r['admin'], {'from': {'listen': here, 'users': []}, 'to': {'listen': '', 'users': []}})

    def test_an_address_taken_meanwhile_keeps_the_dashboard_where_it_is(self):
        moved, first = port(), self.state()['source']
        at = lambda listen: first.replace(f'listen: 127.0.0.1:{self.admin}', f'listen: 127.0.0.1:{listen}')
        self.assertEqual(self.post('apply', source=at(moved), confirm=10)[0], 200)
        with socket.socket() as other:
            other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            for _ in range(100):
                try: other.bind(('127.0.0.1', self.admin)); break
                except OSError: time.sleep(.05)
            other.listen()
            for _ in range(300):
                state = self.at(moved, self.token)[1]
                if state['confirm'] is None: break
                time.sleep(.05)
            self.assertEqual((state['confirm'], state['admin']), (None, {'mode': 'token', 'listen': f'127.0.0.1:{moved}'}))
            self.assertEqual(self.at(moved, self.token, 'config')[1]['source'], first)
            self.assertTrue([e for e in self.at(moved, self.token, 'events')[1] if e['level'] == 'ERROR' and f'stays on 127.0.0.1:{moved}' in e['message']])
        status, r = self.at(moved, self.token, 'apply', {'revision': self.at(moved, self.token)[1]['revision'], 'source': first}); self.assertEqual(status, 200, r)
        for _ in range(40):
            if self.at(self.admin, self.token)[0] == 200: break
            time.sleep(.05)
        self.assertEqual(self.call()[0], 200)

if __name__ == '__main__': unittest.main()
