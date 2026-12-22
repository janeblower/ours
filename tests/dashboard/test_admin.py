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

class Dashboard(unittest.TestCase):
    # What `config` is called with besides the proxy port.
    config_args = {}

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
        cls.path.write_text('# written by hand\n'+cls.base)
        cls.log = open(Path(cls.temp.name) / 'process.log', 'w+')
        # Under systemd (a CI runner is a service) ours keeps the token out of the journal.
        env = {key: value for key, value in os.environ.items() if key != 'JOURNAL_STREAM'}
        cls.process = subprocess.Popen([BINARY, 'run', '-c', str(cls.path), '--dashboard', f'127.0.0.1:{cls.admin}'], stdout=cls.log, stderr=cls.log, env=env)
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
        schema = json.loads((Path(__file__).resolve().parents[2] / 'docs/usage/admin-api.json').read_text())
        def check(value, part, where):
            while '$ref' in part:
                target = schema
                for key in part['$ref'].split('/')[1:]: target = target[key]
                part = target
            kind = part.get('type')
            if kind == 'array':
                self.assertIsInstance(value, list, where)
                for i, item in enumerate(value): check(item, part.get('items', {}), f'{where}[{i}]')
            elif kind == 'object':
                self.assertIsInstance(value, dict, where)
                missing = set(part.get('required', [])) - set(value)
                self.assertFalse(missing, f'{where}: missing {missing}')
                for key, sub in part.get('properties', {}).items():
                    if key in value: check(value[key], sub, f'{where}.{key}')
            if 'const' in part: self.assertEqual(value, part['const'], where)
            if 'enum' in part: self.assertIn(value, part['enum'], where)
        json_answers = lambda ops: 'application/json' in ops['get']['responses']['200'].get('content', {})
        resources = [path[1:] for path, ops in schema['paths'].items() if 'get' in ops and '{' not in path and json_answers(ops)]
        self.assertEqual(sorted(resources), sorted(['status', 'config', 'connections', 'groups', 'outbounds', 'events', 'subscriptions', 'clients']))
        with self.socks():
            for resource in resources:
                status, data = self.call(resource); self.assertEqual(status, 200, (resource, data))
                check(data, schema['paths']['/'+resource]['get']['responses']['200']['content']['application/json']['schema'], resource)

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
        self.assertIn(f'http://127.0.0.1:{self.admin}/', page); self.assertNotIn('<script', page); conn.close()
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

    def test_03_route_simulation_uses_active_rules(self):
        status, r = self.post('route', inbound='local', destination='www.example.org:443', network='tcp')
        self.assertEqual(status, 200, r); self.assertEqual((r['decision'], r['outbound']), ('outbound', 'B')); self.assertTrue(r['trace'][0]['matched'])
        status, r = self.post('route', inbound='local', destination='zzz.test:443', network='tcp')
        self.assertEqual(status, 200, r); self.assertEqual((r['decision'], r['outbound'], r['method']), ('default', 'choice', ''))
        self.assertEqual(self.post('route', inbound='missing', destination='example.org:443')[0], 400)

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
        self.assertEqual(self.post('preview', source='{"outbounds": [{"type": "direct", "tag": "A"}]}')[0], 400, 'sing-box JSON is not a configuration')
        self.assertEqual(self.state()['revision'], old['revision'])
        self.assertEqual(self.call('apply', {'revision': '0', 'source': '{}'})[0], 409)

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
        self.assertEqual(self.post('save')[0], 409); self.assertIn('external change', self.path.read_text())
        self.process.send_signal(signal.SIGHUP)
        for _ in range(50):
            if 'external change' in self.state()['source']: break
            time.sleep(.05)
        else: self.fail('signal reload was not reflected in dashboard')
        self.path.chmod(0o640)
        self.assertEqual(self.post('save')[0], 200)
        self.assertEqual(self.path.read_text(), self.state()['source'])
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)

    def test_09_event_history_and_exportable_unexposed_values(self):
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

    def test_13_adblock_is_added_through_the_draft_and_served_by_its_module(self):
        self.assertNotIn('adblock', self.state()['modules'])
        source = self.state()['source']
        status, r = self.post('draft', source=source, op='append', path='adblock.rules', value="'||ads.example^'")
        self.assertEqual(status, 200, r); self.assertTrue(r['source'].startswith(source.rstrip()), r['source'])
        status, r = self.post('apply', source=r['source']); self.assertEqual(status, 200, r)
        self.assertIn('adblock', self.state()['modules'])
        status, s = self.call('adblock/status'); self.assertEqual(status, 200, s); self.assertEqual((s['rules'], s['active']), (1, True))
        status, c = self.post('adblock/check', domain='x.ads.example'); self.assertEqual((c['result'], c['rule'], c['list']), ('blocked', '||ads.example^', 'rules'), c)
        status, s = self.post('adblock/pause', minutes=5); self.assertEqual((status, s['active']), (200, False), s)
        status, r = self.post('draft', source=self.state()['source'], op='set', path='adblock.enabled', value='false')
        self.assertIn('rules:\n    - \'||ads.example^\'\n  enabled: false', r['source'])
        self.assertEqual(self.call('adblock/missing')[0], 404)
        self.assertEqual(self.post('rollback')[0], 200)
        self.assertNotIn('adblock', self.state()['modules'])

if __name__ == '__main__': unittest.main()
