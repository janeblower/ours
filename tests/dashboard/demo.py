#!/usr/bin/env python3
"""Read-only dashboard demo. No proxy listeners, TPROXY sockets or packet injection.

Connections/counters are synthetic; rule traces are produced by the real CLI explain
against pinned local snapshots of the example's local and remote rule sets.
"""
import argparse
import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
WEB = ROOT / 'app/ui/web'
BINARY = os.environ.get('OURS_BINARY', str(Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')) / 'debug/ours'))
SAMPLES = [
    ('chatgpt.com:443', 'local', 'tcp', 'tls'),
    ('claude.ai:443', 'transparent', 'tcp', 'tls'),
    ('github.com:443', 'local', 'tcp', 'tls'),
    ('api.github.com:443', 'transparent', 'tcp', 'tls'),
    ('telegram.org:443', 'transparent', 'tcp', 'tls'),
    ('149.154.167.51:443', 'transparent', 'udp', 'quic'),
    ('nas.home.arpa:443', 'local', 'tcp', 'tls'),
    ('ads.example.org:443', 'transparent', 'tcp', 'tls'),
    ('192.168.1.1:53', 'transparent', 'udp', 'dns'),
    ('example.org:443', 'local', 'tcp', 'tls'),
]


def model(view):
    """What the dashboard reads of the configuration the modules decoded, as its app.js builds it."""
    def entities(section):
        result = []
        for tag, entity in view.get(section, {}).items():
            item = dict(entity.get(entity['type']) or {}, tag=tag, type=entity['type'])
            if (entity.get('dial') or {}).get('detour'): item['detour'] = entity['dial']['detour']
            result.append(item)
        return result
    sections = view.get('sections', {})
    config = dict(inbounds=entities('inbounds'), outbounds=entities('outbounds'), endpoints=entities('endpoints'))
    if 'route' in sections or 'route.rules' in sections:
        config['route'] = dict(sections.get('route') or {}, rules=sections.get('route.rules') or [], rule_set=entities('rule_sets'))
    if 'dns' in sections: config['dns'] = sections['dns']
    return config


def graph(config):
    nodes = {}
    def add(kind, tag='', dependencies=()):
        key = f'{kind}[{tag}]' if tag else kind
        nodes[key] = dict(id=key, kind=kind, tag=tag, dependencies=list(dict.fromkeys(dependencies)), unresolved=[])
    for i, inbound in enumerate(config.get('inbounds', [])):
        add('inbound', inbound.get('tag', str(i)))
    for i, outbound in enumerate(config.get('outbounds', [])):
        deps = [f'outbound[{tag}]' for tag in outbound.get('members', [])]
        if outbound.get('detour'): deps.append(f'outbound[{outbound["detour"]}]')
        add('outbound', outbound.get('tag', str(i)), deps)
    for endpoint in config.get('endpoints', []):
        add('outbound', endpoint['tag'])
    route = config.get('route')
    if route is not None:
        deps = []
        def references(rule):
            if rule.get('outbound'): deps.append(f'outbound[{rule["outbound"]}]')
            sets = rule.get('rule_set', [])
            for tag in [sets] if isinstance(sets, str) else sets: deps.append(f'rule-set[{tag}]')
            for child in rule.get('rules', []): references(child)
        for rule in route.get('rules', []): references(rule)
        if route.get('final'): deps.append(f'outbound[{route["final"]}]')
        add('route', dependencies=deps)
        for rule in route.get('rule_set', []):
            dep = [f'outbound[{rule["download_detour"]}]'] if rule.get('download_detour') else []
            add('rule-set', rule['tag'], dep)
    if 'dns' in config:
        dns = config['dns']
        deps = []
        def dns_references(rule):
            if rule.get('server'): deps.append(f'dns-server[{rule["server"]}]')
            for child in rule.get('rules', []): dns_references(child)
        for rule in dns.get('rules', []): dns_references(rule)
        if dns.get('final'): deps.append(f'dns-server[{dns["final"]}]')
        for i, server in enumerate(dns.get('servers', [])):
            detour = (server.get('dial') or {}).get('detour')
            server_deps = [f'outbound[{detour}]'] if detour else []
            add('dns-server', server.get('tag', str(i)), server_deps)
        add('dns', dependencies=deps)
    for node in nodes.values():
        node['unresolved'] = [d for d in node['dependencies'] if d not in nodes]
        node['dependencies'] = [d for d in node['dependencies'] if d in nodes]
    return sorted(nodes.values(), key=lambda n: n['id'])


def rank(group):
    """How a group chooses: the name of its rank, `manual` without one."""
    chosen = group.get('rank') or 'manual'
    return chosen if isinstance(chosen, str) else next(iter(chosen))

def manual(group):
    return rank(group) == 'manual'

def default(group):
    chosen = group.get('rank')
    named = chosen.get('manual') if isinstance(chosen, dict) else None
    return (named or {}).get('default') or next(iter(group.get('members', [])), '')

class Demo:
    def __init__(self, binary, config_path):
        self.binary = str(Path(binary).resolve())
        self.temp = tempfile.TemporaryDirectory(prefix='dashboard-demo-')
        self.source = config_path.read_text()
        view = json.loads(subprocess.run([self.binary, 'check', '--view', '-c', str(config_path.resolve())], cwd=ROOT, check=True, capture_output=True, text=True, timeout=20).stdout)
        self.view, self.objects = view['config'], view['objects']
        self.config = model(self.view)
        self.started, self.wall = time.monotonic(), time.time()
        # explain runs on the same configuration with each remote rule-set read from its pinned snapshot.
        runtime = self.source
        snapshots = json.loads((HERE / 'rule-sets/snapshots.json').read_text())
        hashes = {f['file']: f['sha256'] for f in snapshots['files']}
        for rule in self.config.get('route', {}).get('rule_set', []):
            if rule['type'] != 'remote': continue
            # The view hides what a URL carries after its host; the object's text, with that part
            # left open, finds the rule-set in the YAML as written.
            written = ''.join(f'    {re.escape(line)}\n' for line in self.objects[f'rule-set[{rule["tag"]}]']['text'].split('\n'))
            found = list(re.finditer(f'(?<=\\n  {re.escape(rule["tag"])}:\\n)' + written.replace('REDACTED', r'(\S+)'), runtime))
            if len(found) != 1: raise ValueError(f'rule-set {rule["tag"]} is not written once as its object says')
            name = Path(urlsplit(rule['url'].replace('REDACTED', found[0][1])).path).name
            path = HERE / 'rule-sets' / name
            if name not in hashes or hashlib.sha256(path.read_bytes()).hexdigest() != hashes[name]:
                raise ValueError(f'missing/modified pinned remote snapshot: {name}')
            runtime = runtime[:found[0].start()] + f'    file: {path}\n' + runtime[found[0].end():]
        self.runtime = Path(self.temp.name) / 'offline.yaml'
        self.runtime.write_text(runtime)
        self.connections = []
        inbound_tags = [o.get('tag', str(i)) for i, o in enumerate(self.config.get('inbounds', []))]
        inbound_types = {o.get('tag', str(i)): o.get('type') for i, o in enumerate(self.config.get('inbounds', []))}
        # A transparent client that resolved through FakeIP connects to an address from its pool.
        pool = next((ipaddress.ip_network(s['inet4_range']) for s in self.config.get('dns', {}).get('servers', [])
                     if s.get('type') == 'fakeip' and s.get('inet4_range')), None)
        for i, (destination, inbound, network, protocol) in enumerate(SAMPLES, 1):
            if inbound not in inbound_tags: inbound = next(iter(inbound_tags), '')
            source = f'192.0.2.{10+i}:{42000+i}'
            result = self.explain(dict(destination=destination, inbound=inbound, network=network, protocol=protocol, source=source))
            rejected = result['decision'].startswith('reject')
            host, port = destination.rsplit(':', 1)
            fake = f'{pool.network_address + 2 + i}:{port}' if pool and inbound_types.get(inbound) == 'tproxy' and not host[0].isdigit() else None
            self.connections.append(dict(id=f'demo-{i:02d}', synthetic=True, inbound=inbound, network=network,
                source=source, destination=destination, original=fake or destination, fake=fake, reverse=None, domain=destination.rsplit(':',1)[0] if not destination[0].isdigit() else '',
                protocol=protocol, resolved=[], chain=result['chain'], state='rejected' if rejected else 'closed' if i in (4,7) else 'active', reason='default' if rejected else '',
                closed=rejected or i in (4,7), elapsed_ms=1200+i*5321, up=0 if rejected else i*19284,
                down=0 if rejected else i*681240, trace=result['trace'], trace_truncated=False))

    def chain(self, tag):
        result, seen = [], set()
        by_tag = {o.get('tag', str(i)): o for i,o in enumerate(self.config.get('outbounds', []))}
        while tag and tag not in seen:
            seen.add(tag); result.append(tag)
            outbound = by_tag.get(tag, {})
            if outbound.get('type') != 'group' or not manual(outbound): break
            tag = default(outbound)
        return result

    def explain(self, flags):
        command = [self.binary, 'explain', '-c', str(self.runtime)]
        for key in ('inbound','destination','network','source','protocol','domain','client'):
            if flags.get(key): command += ['--'+key, str(flags[key])]
        process = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=20)
        if process.returncode: raise ValueError(process.stderr.strip() or 'explain failed')
        steps, decision, chain = [], '', []
        for line in process.stdout.splitlines():
            match = re.match(r'^rule\[(\d+)\] (.*?) => (.*): (matched|no match)$', line)
            if match:
                index, rule, action, verdict = match.groups()
                steps.append(dict(index=int(index),rule=rule,action=action,matched=verdict=='matched',why=''))
            elif line.startswith('    ') and steps: steps[-1]['why'] += line.strip()
            elif line.startswith('=> '):
                decision = line[3:]
                chosen = re.match(r'outbound (\S+)', decision)
                chain = self.chain(chosen[1]) if chosen else ['reject'] if decision.startswith('reject') else []
        return dict(decision=decision, destination=flags.get('destination',''), trace=steps, chain=chain,
                    note='Симуляция explain; remote rule-set загружены из зафиксированных локальных снимков.')

    def route(self, flags):
        """The answer of /api/v1/route: explain's decision as the API codes it."""
        result = self.explain(flags); decision = result['decision']
        kind, method = decision.split(' ', 1)[0], re.search(r'\((drop|reply)\)', decision)
        result['outbound'] = decision.split()[1] if kind == 'outbound' else ''
        result['method'] = (method[1] if method else 'default') if kind == 'reject' else ''
        result['decision'] = 'default' if '(route.final' in decision else kind
        return result

    def state(self):
        connections = copy.deepcopy(self.connections)
        delta = int(time.monotonic() - self.started)
        for i,c in enumerate(connections, 1):
            if not c['closed']:
                c['elapsed_ms'] += delta*1000; c['up'] += delta*i*768; c['down'] += delta*i*4096
            c['started_ms'] = int(time.time()*1000) - c['elapsed_ms']
        groups = []
        for o in self.config['outbounds']:
            if o['type'] == 'group':
                choice = default(o) if manual(o) else ''
                groups.append(dict(tag=o['tag'],kind=rank(o),members=o['members'],tcp=choice,udp=choice,chosen=dict(tcp=[choice][:bool(choice)],udp=[choice][:bool(choice)]),delays=[]))
        now = int(time.time()*1000)
        outbounds = [dict(tag=e['tag'],kind=e['type'],status=dict(mode='userspace',interface='wg-'+e['tag'],mtu=e.get('mtu',1408),
                     peers=[dict(public_key=p.get('public_key',''),endpoint=f"{p.get('address')}:{p.get('port')}",handshake_ms=now-(delta%120+5)*1000,tx=delta*2048,rx=delta*16384) for p in e.get('peers',[])]))
                     for e in self.config.get('endpoints',[]) if e.get('type')=='wireguard']
        return dict(demo=True,revision='demo-1',source=self.source,config=self.view,objects=self.objects,graph=graph(self.config),connections=connections,
                    total_live=sum(not c['closed'] for c in connections),omitted=0,groups=groups,outbounds=outbounds,
                    summary=dict(total_live=sum(not c['closed'] for c in connections),shown=len(connections),omitted=0,
                                 up=sum(c['up'] for c in connections),down=sum(c['down'] for c in connections),errors=0),
                    events=[dict(time_ms=int(self.wall*1000),level='INFO',message='Демо: 10 синтетических соединений; traces получены настоящим CLI explain без внешних dials и TPROXY.')],
                    can_rollback=False,can_save=False,saved=True,now_ms=now)


# The Admin API's resources, as the keys of the demo's state each one answers with.
RESOURCES = {
    'status': ('demo', 'revision', 'now_ms', 'can_rollback', 'can_save', 'saved', 'summary', 'groups', 'outbounds'),
    'config': ('revision', 'source', 'config', 'objects', 'graph'),
    'connections': ('connections', 'total_live', 'omitted'),
    'groups': 'groups',
    'outbounds': 'outbounds',
    'events': 'events',
    'subscriptions': 'subscriptions',
}


def resource(state, name):
    keys = RESOURCES[name]
    if isinstance(keys, str): return state.get(keys, [])
    return {key: state[key] for key in keys}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary',default=BINARY)
    parser.add_argument('--config',type=Path,default=HERE/'example.yaml')
    parser.add_argument('--port',type=int,default=9091)
    args=parser.parse_args()
    demo=Demo(args.binary,args.config)
    page=Path(demo.temp.name)/'page'
    subprocess.run(['bun','run','build','--outDir',page],cwd=WEB,check=True,stdout=subprocess.DEVNULL)
    token=secrets.token_hex(24)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def reply(self,status,body,kind='application/json'):
            data=(json.dumps(body,ensure_ascii=False) if kind=='application/json' else body).encode()
            self.send_response(status);self.send_header('Content-Type',kind);self.send_header('Content-Length',str(len(data)))
            self.send_header('Cache-Control','no-store');self.send_header('Referrer-Policy','no-referrer')
            self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers();self.wfile.write(data)
        def authorized(self):
            return self.headers.get('Authorization')=='Bearer '+token and self.headers.get('Host')==f'127.0.0.1:{server.server_port}'
        def do_GET(self):
            if self.path.startswith('/api/v1/') and self.path[8:] in RESOURCES:
                self.reply(200,resource(demo.state(),self.path[8:])) if self.authorized() else self.reply(401,{'error':'Use the printed demo URL'})
            elif self.path in ('/', '/app.js', '/style.css', '/favicon.svg'):
                name='index.html' if self.path=='/' else self.path[1:]
                kind = {
                    '.html': 'text/html; charset=utf-8',
                    '.js': 'text/javascript; charset=utf-8',
                    '.css': 'text/css; charset=utf-8',
                    '.svg': 'image/svg+xml',
                }[Path(name).suffix]
                self.reply(200, (page / name).read_text(), kind)
            else: self.reply(404,{'error':'not found'})
        def do_POST(self):
            if not self.authorized(): self.reply(401,{'error':'Use the printed demo URL'}); return
            if self.path!='/api/v1/route': self.reply(403,{'error':'Демо только для просмотра. Используйте настоящий run --dashboard для применения изменений.'}); return
            try:
                length=int(self.headers.get('Content-Length','0'))
                if not 0<length<=16384: raise ValueError('request too large/empty')
                body=json.loads(self.rfile.read(length));self.reply(200,demo.route(body))
            except (ValueError,subprocess.TimeoutExpired) as error:self.reply(400,{'error':str(error)})
    server=ThreadingHTTPServer(('127.0.0.1',args.port),Handler)
    print(f'DEMO (synthetic connections, no TPROXY): http://127.0.0.1:{server.server_port}/#token={token}',flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close();demo.temp.cleanup()

if __name__=='__main__': main()
