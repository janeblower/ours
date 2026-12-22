"""Interoperability of the later protocols with sing-box, in both directions.

Each case is a client with a SOCKS inbound and a server relaying through direct: ours against
sing-box each way, and ours against itself. A case the server must refuse (TCP Brutal without
the kernel module) checks that the client's log gives the server's reason. Eight flows run twice, each a 128 KiB TCP echo and UDP datagrams
of 1, 1200 and 9000 bytes. Requires built binaries; uses only loopback.
"""
import argparse
import concurrent.futures
import contextlib
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from obfs_server import obfs_server  # noqa: E402
from pair import HOST, Entity, check_sing_box, write  # noqa: E402
from vless_singbox import DATA, echo, exact, exchange, port, socks  # noqa: E402

PASSWORD = 'eXr2FpZxq1'


def server_tls():
    return {'certificate_path': str(DATA / 'server.pem'), 'key_path': str(DATA / 'server.key')}


def client_tls():
    return {'sni': 'example.com', 'certificate_path': str(DATA / 'ca.pem')}


def anytls(listen, variant, stack):
    server = Entity('anytls', listen, users=[{'name': 'user', 'password': PASSWORD}], tls=server_tls())
    if variant == 'scheme':
        server.members['padding_scheme'] = ['stop=5', '0=20-40', '1=100-300', '2=300-500,c,500-900', '3=50-60,400-600', '4=1000-1200']
    client = Entity('anytls', listen, 'proxy', password=PASSWORD, tls=client_tls())
    return server, client, 'tcp'


SS_KEY = 'MTIzNDU2Nzg5MDEyMzQ1Ng=='
SS_METHOD = '2022-blake3-aes-128-gcm'


def shadowtls(listen, variant, stack):
    """ShadowTLS in front of Shadowsocks: the pairing its detours exist for. TCP only."""
    version = int(variant[1])
    # Version 2 compares hashes of what was relayed, which TLS 1.3 tickets sent after the
    # handshake make a race; a TLS 1.2 server sends nothing the client does not read.
    handshake = stack.enter_context(echo(tls=True, tls12=version < 3))
    inner = port()
    front = Entity('shadowtls', listen, version=version, detour='ss-in',
                   sing_box={'handshake': {'server': HOST, 'server_port': handshake}},
                   native={'handshake': {'server': f'{HOST}:{handshake}'}})
    if version == 2:
        front.members['password'] = PASSWORD
    if version == 3:
        front.members.update(users=[{'name': 'user', 'password': PASSWORD}], strict_mode=True)
    behind = Entity('shadowsocks', inner, 'ss-in', method=SS_METHOD, password=SS_KEY)
    client = Entity('shadowsocks', inner, 'proxy', method=SS_METHOD, password=SS_KEY, detour='front')
    hop = Entity('shadowtls', listen, 'front', version=version, password=PASSWORD, tls=client_tls())
    return [front, behind], [client, hop], 'tcp-only'


def hysteria2(listen, variant, stack):
    server = Entity('hysteria2', listen, users=[{'name': 'user', 'password': PASSWORD}], tls=server_tls())
    client = Entity('hysteria2', listen, 'proxy', password=PASSWORD, tls=client_tls())
    if variant == 'salamander':
        for entity in (server, client):
            entity.only['sing_box']['obfs'] = {'type': 'salamander', 'password': 'obfs-' + PASSWORD}
            entity.only['native']['obfs'] = {'salamander': {'password': 'obfs-' + PASSWORD}}
    if variant == 'brutal':
        server.members.update(up_mbps=400, down_mbps=400)
        client.members.update(up_mbps=300, down_mbps=300)
    # A packet may carry 4096 bytes at most.
    return server, client, 'udp-4000'


def hysteria(listen, variant, stack):
    server = Entity('hysteria', listen, users=[{'name': 'user', 'auth_str': PASSWORD}], up_mbps=400, down_mbps=400, tls=server_tls())
    client = Entity('hysteria', listen, 'proxy', auth_str=PASSWORD, up_mbps=300, down='300 Mbps', tls=client_tls())
    if variant == 'xplus':
        for entity in (server, client):
            entity.only['sing_box']['obfs'] = 'obfs-' + PASSWORD
            entity.only['native']['obfs'] = {'xplus': {'password': 'obfs-' + PASSWORD}}
    return server, client, 'udp'


TUIC_UUID = 'a3482e88-686a-4a58-8126-99c9df64b7bf'


def tuic(listen, variant, stack):
    server = Entity('tuic', listen, users=[{'name': 'user', 'uuid': TUIC_UUID, 'password': PASSWORD}], tls=server_tls())
    client = Entity('tuic', listen, 'proxy', uuid=TUIC_UUID, password=PASSWORD, tls=client_tls())
    if variant == 'quic':
        client.only['sing_box']['udp_relay_mode'] = 'quic'
        client.only['native']['relay'] = 'quic'
        server.members['congestion_control'] = client.members['congestion_control'] = 'bbr'
    if variant == 'over-stream':
        client.only['sing_box']['udp_over_stream'] = True
        client.only['native']['relay'] = 'stream'
        server.members['congestion_control'] = client.members['congestion_control'] = 'new_reno'
    if variant == 'zero-rtt':
        server.members['zero_rtt_handshake'] = client.members['zero_rtt_handshake'] = True
    return server, client, 'udp'


MUX = {'h2mux': ('h2mux', False), 'smux': ('smux', False), 'yamux-padding': ('yamux', True)}
BRUTAL = {'up_mbps': 100, 'down_mbps': 100}


def multiplexed(server, client, variant):
    """sing-mux on both sides; a Brutal variant is refused at the server, where the kernel module
    is missing, and the client says so."""
    if variant in MUX:
        protocol, padding = MUX[variant]
        server.mux = {'padding': padding}
        client.mux = {'protocol': protocol, 'max_connections': 2, 'min_streams': 2, 'padding': padding}
        return 'stream'
    if variant.startswith('brutal'):
        server.mux = {'brutal': BRUTAL} if variant == 'brutal' else {}
        client.mux = {'protocol': 'h2mux', 'brutal': BRUTAL}
        return 'refused:' + ('remote error: enable TCP Brutal' if variant == 'brutal' else 'remote error: brutal is not enabled by the server')
    return 'stream'


def trojan(listen, variant, stack):
    server = Entity('trojan', listen, users=[{'name': 'user', 'password': PASSWORD}], tls=server_tls())
    client = Entity('trojan', listen, 'proxy', password=PASSWORD, tls=client_tls())
    return server, client, multiplexed(server, client, variant)


def shadowsocks(listen, variant, stack):
    server = Entity('shadowsocks', listen, method=SS_METHOD, password=SS_KEY)
    client = Entity('shadowsocks', listen, 'proxy', method=SS_METHOD, password=SS_KEY)
    if variant.startswith('uot'):
        version = int(variant[3])
        client.only['sing_box']['udp_over_tcp'] = {'enabled': True, 'version': version}
        client.only['native']['udp_over_tcp'] = {'version': version}
        return server, client, 'stream'
    return server, client, multiplexed(server, client, variant)


V2RAY_PLUGIN = None


@contextlib.contextmanager
def v2ray_plugin_server(listen, upstream, tls):
    arguments = [V2RAY_PLUGIN, '-server', '-localAddr', HOST, '-localPort', str(listen), '-remoteAddr', HOST,
                 '-remotePort', str(upstream), '-host', 'example.com', '-path', '/v2', '-loglevel', 'none']
    if tls:
        arguments += ['-tls', '-cert', str(DATA / 'server.pem'), '-key', str(DATA / 'server.key')]
    process = subprocess.Popen(arguments, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        yield
    finally:
        process.terminate()
        process.wait()


def plugin(listen, variant, stack):
    """A Shadowsocks server behind a plugin's server; UDP has no plugin, so these are TCP only."""
    inner = port()
    server = Entity('shadowsocks', inner, method=SS_METHOD, password=SS_KEY)
    name, mode = variant.split('-', 1)
    if name == 'obfs':
        stack.enter_context(obfs_server(mode, listen, inner))
        name, options = 'obfs-local', f'obfs={mode};obfs-host=example.com'
    else:
        if V2RAY_PLUGIN is None:
            raise SkipCase('no --v2ray-plugin')
        stack.enter_context(v2ray_plugin_server(listen, inner, mode == 'wss'))
        # The v2fly-based server of v2ray-plugin takes mux.cool only: without it sing-box fails too.
        options = 'host=example.com;path=/v2' + (f';tls;cert={DATA / "ca.pem"}' if mode == 'wss' else '')
        name = 'v2ray-plugin'
    client = Entity('shadowsocks', listen, 'proxy', method=SS_METHOD, password=SS_KEY,
                    sing_box={'plugin': name, 'plugin_opts': options}, native={'plugin': {name: options}})
    return server, client, 'tcp-only'


class SkipCase(Exception):
    pass


# name -> (builder, variants)
PROTOCOLS = {
    'anytls': (anytls, ['default', 'scheme']),
    'shadowtls': (shadowtls, ['v1', 'v2', 'v3']),
    'hysteria2': (hysteria2, ['default', 'salamander', 'brutal']),
    'hysteria': (hysteria, ['default', 'xplus']),
    'tuic': (tuic, ['native', 'quic', 'over-stream', 'zero-rtt']),
    'trojan': (trojan, ['plain', 'h2mux', 'smux', 'yamux-padding', 'brutal', 'brutal-off']),
    'shadowsocks': (shadowsocks, ['h2mux', 'smux', 'yamux-padding', 'uot1', 'uot2', 'brutal']),
    'ss-plugin': (plugin, ['obfs-http', 'obfs-tls', 'v2ray-ws', 'v2ray-wss']),
}


def refused(socks_port, tcp_port, processes, text):
    """One connection that must not get through, and the client's log saying why."""
    try:
        with socks(socks_port, 1, tcp_port)[0] as conn:
            conn.sendall(b'x')
            if exact(conn, 1) == b'x':
                raise AssertionError('the connection got through')
    except (OSError, EOFError, AssertionError) as error:
        if 'got through' in str(error):
            raise
    deadline = time.monotonic() + 5
    log = processes[1][1]
    while True:
        log.flush()
        log.seek(0)
        if text in log.read():
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f'no {text!r} in the client log')
        time.sleep(.1)


def wait_ready(processes, number, kind):
    deadline = time.monotonic() + 5
    while True:
        if any(proc.poll() is not None for proc, _ in processes):
            raise RuntimeError('proxy exited during startup')
        try:
            if kind == 'udp':
                # A bound UDP port refuses a second bind; nothing answers a probe.
                with socket.socket(type=socket.SOCK_DGRAM) as probe:
                    probe.bind(('127.0.0.1', number))
            else:
                with socket.create_connection(('127.0.0.1', number), timeout=.2):
                    return
        except OSError:
            if kind == 'udp':
                return
        if time.monotonic() >= deadline:
            raise TimeoutError(f'listener {number} did not start')
        time.sleep(.05)


def run(args, direction, name, variant):
    label = f'{direction} {name} {variant}'
    builder, _ = PROTOCOLS[name]
    socks_port, listen = port(), port()
    binaries = {'ours-to-go': (args.ours, args.sing_box), 'go-to-ours': (args.sing_box, args.ours), 'ours-to-ours': (args.ours, args.ours)}[direction]
    with contextlib.ExitStack() as stack, tempfile.TemporaryDirectory(prefix='proto-interop-') as tmp:
        server_in, client_out, kind = builder(listen, variant, stack)
        as_list = lambda value: value if isinstance(value, list) else [value]
        client = [Entity('socks', socks_port)], as_list(client_out)
        server = as_list(server_in), [Entity('direct')]
        tcp_port = stack.enter_context(echo())
        sizes = (1, 1200, 4000) if kind == 'udp-4000' else (1, 1200, 9000)
        kind = 'udp' if kind == 'udp-4000' else kind
        expected_refusal = kind.split(':', 1)[1] if kind.startswith('refused:') else None
        kind = 'tcp-only' if expected_refusal else kind
        udp_ports = [] if kind == 'tcp-only' else [stack.enter_context(echo(udp=True)) for _ in range(2)]
        processes = []
        try:
            for role, binary, config in [('server', binaries[1], server), ('client', binaries[0], client)]:
                path = write(pathlib.Path(tmp), role, binary == args.ours, *config)
                log = stack.enter_context(open(pathlib.Path(tmp) / (role + '.log'), 'w+'))
                processes.append((subprocess.Popen([binary, 'run', '-c', str(path)], stdout=log, stderr=log), log))
            wait_ready(processes, listen, 'tcp' if kind == 'stream' else kind)
            for entity in as_list(server_in):
                if entity.port not in (None, listen) and kind != 'udp':
                    wait_ready(processes, entity.port, 'tcp')
            wait_ready(processes, socks_port, 'tcp')
            if expected_refusal:
                refused(socks_port, tcp_port, processes, expected_refusal)
            else:
                with concurrent.futures.ThreadPoolExecutor(8) as pool:
                    for _ in range(2):
                        for job in [pool.submit(exchange, socks_port, tcp_port, udp_ports, flow, False, sizes) for flow in range(8)]:
                            job.result()
        except BaseException:
            print('FAIL', label, flush=True)
            for _, log in processes:
                log.flush(); log.seek(0)
                content = log.read()
                with tempfile.NamedTemporaryFile(mode='w', prefix='proto-interop-failure-', suffix='.log', delete=False) as saved:
                    saved.write(content)
                errors = [line for line in content.splitlines() if re.search(r'error|failed|invalid|refused', line, re.I)]
                print('Full log:', saved.name, flush=True)
                print('\n'.join(errors[-20:]) or content[-2000:], flush=True)
            raise
        finally:
            for proc, _ in processes:
                proc.terminate()
            for proc, _ in processes:
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait()
    print('PASS', label, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ours', required=True)
    parser.add_argument('--sing-box', required=True)
    parser.add_argument('--match', help='run labels containing this text')
    parser.add_argument('--v2ray-plugin', help='a v2ray-plugin binary, for its server; without it those cases are skipped')
    args = parser.parse_args()
    check_sing_box(args.sing_box)
    global V2RAY_PLUGIN
    V2RAY_PLUGIN = args.v2ray_plugin
    count = 0
    for name, (_, variants) in PROTOCOLS.items():
        for variant in variants:
            for direction in ['ours-to-go', 'go-to-ours', 'ours-to-ours']:
                if args.match and args.match not in f'{direction} {name} {variant}':
                    continue
                try:
                    run(args, direction, name, variant)
                except SkipCase as reason:
                    print('SKIP', direction, name, variant, reason, flush=True)
                    continue
                count += 1
    print(f'{count} cases passed')


if __name__ == '__main__':
    main()
