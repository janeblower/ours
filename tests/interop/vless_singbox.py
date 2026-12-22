"""VLESS/sing-mux interoperability with sing-box, in both directions.

Exercises concurrent TCP/UDP, repeated streams, packet addresses, transports,
TLS/REALITY and SOCKS detours. Requires built binaries; uses only loopback.
"""
import argparse
import concurrent.futures
import contextlib
import pathlib
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from pair import Entity, check_sing_box, write  # noqa: E402
from ports import free_port  # noqa: E402

UUID = 'b831381d-6324-4d53-ad4f-8cda48b30811'
DATA = pathlib.Path(__file__).resolve().parents[2] / 'modules/system/tls/tests/data'


def port():
    return free_port()


def exact(sock, count):
    result = bytearray()
    while len(result) < count:
        chunk = sock.recv(count - len(result))
        if not chunk:
            raise EOFError(f'expected {count} bytes, got {len(result)}')
        result.extend(chunk)
    return bytes(result)


@contextlib.contextmanager
def echo(tls=False, udp=False, tls12=False):
    sock = socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    sock.bind(('127.0.0.1', 0))
    sock.settimeout(.2)
    stopped = threading.Event()
    if not udp:
        sock.listen()
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2 if tls12 else ssl.TLSVersion.TLSv1_3
        if tls12:
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(DATA / 'server.pem', DATA / 'server.key')
        # The REALITY site: sing-box's server sends its own EncryptedExtensions, which acknowledge
        # the SNI, in the site's record lengths; OpenSSL acknowledges it only with a callback.
        ctx.sni_callback = lambda *_: None

    def connection(conn):
        try:
            with conn:
                if tls:
                    conn = ctx.wrap_socket(conn, server_side=True)
                with conn:
                    while chunk := conn.recv(65536):
                        conn.sendall(chunk)
        except (OSError, ssl.SSLError):
            pass

    def serve():
        while not stopped.is_set():
            try:
                if udp:
                    data, source = sock.recvfrom(65535)
                    sock.sendto(data, source)
                else:
                    conn, _ = sock.accept()
                    threading.Thread(target=connection, args=(conn,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield sock.getsockname()[1]
    finally:
        stopped.set()
        sock.close()


def socks(port_number, command, target=0):
    sock = socket.create_connection(('127.0.0.1', port_number), timeout=10)
    try:
        sock.sendall(b'\x05\x01\x00')
        assert exact(sock, 2) == b'\x05\x00'
        sock.sendall(bytes([5, command, 0, 1, 127, 0, 0, 1]) + target.to_bytes(2, 'big'))
        head = exact(sock, 4)
        assert head[:2] == b'\x05\x00', head
        reply = exact(sock, {1: 6, 4: 18}[head[3]])
        return sock, int.from_bytes(reply[-2:], 'big')
    except BaseException:
        sock.close()
        raise


def exchange(socks_port, tcp_port, udp_ports, flow, udp_only=False, sizes=(1, 1200, 9000)):
    if not udp_only:
        payload = bytes((i * 17 + flow) % 256 for i in range(128 * 1024))
        with socks(socks_port, 1, tcp_port)[0] as conn:
            # Read concurrently so HTTP/2 and smux windows cannot deadlock the sender.
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                received = pool.submit(exact, conn, len(payload))
                conn.sendall(payload)
                assert received.result() == payload, f'TCP payload mismatch flow={flow}'
    control, relay = socks(socks_port, 3)
    with control, socket.socket(type=socket.SOCK_DGRAM) as datagram:
        datagram.settimeout(10)
        for size in sizes:
            for target in udp_ports:
                payload = bytes([flow]) * size
                header = b'\0\0\0\1\x7f\0\0\1' + target.to_bytes(2, 'big')
                datagram.sendto(header + payload, ('127.0.0.1', relay))
                reply, _ = datagram.recvfrom(65535)
                assert reply == header + payload, f'UDP mismatch flow={flow} size={size}'


def label_for(direction, transport, protection, mux, detour, padding):
    return f'{direction}/{transport}/{protection}/{mux or "no-mux"}/detour={detour}/padding={padding}'


def run(args, direction, transport, protection, mux, detour, padding):
    label = label_for(direction, transport, protection, mux, detour, padding)
    socks_port, vless_port, hop_port = port(), port(), port()
    with contextlib.ExitStack() as stack:
        tcp_port = stack.enter_context(echo())
        udp_ports = [stack.enter_context(echo(udp=True)) for _ in range(2)]
        server_in = Entity('vless', vless_port, users=[{'uuid': UUID}])
        client_out = Entity('vless', vless_port, 'proxy', uuid=UUID)
        if transport.startswith('socks-uot-'):
            version = int(transport[-1])
            server_in = Entity('socks', vless_port)
            client_out = Entity('socks', vless_port, 'proxy', sing_box={'udp_over_tcp': {'enabled': True, 'version': version}},
                                native={'udp_over_tcp': {'version': version}})
        elif transport != 'tcp':
            members = {'service_name': 'interop'} if transport == 'grpc' else {'path': '/interop'}
            server_in.transport = client_out.transport = (transport, members)
        if protection == 'tls':
            server_in.tls = {'certificate_path': str(DATA / 'server.pem'), 'key_path': str(DATA / 'server.key')}
            client_out.tls = {'sni': 'example.com', 'certificate_path': str(DATA / 'ca.pem')}
        elif protection == 'reality':
            site = stack.enter_context(echo(tls=True))
            keys = dict(line.split(': ', 1) for line in subprocess.check_output([args.sing_box, 'generate', 'reality-keypair'], text=True).splitlines())
            server_in.tls = {'sni': 'example.com', 'reality': {'handshake': {'server': f'127.0.0.1:{site}'}, 'private_key': keys['PrivateKey'], 'short_id': ['0123']}}
            client_out.tls = {'sni': 'example.com', 'utls': {'fingerprint': 'chrome'}, 'reality': {'public_key': keys['PublicKey'], 'short_id': '0123'}}
        if mux:
            server_in.mux = {'padding': padding}
            client_out.mux = {'protocol': mux, 'max_connections': 2, 'min_streams': 2, 'padding': padding}
        if args.udp_only:
            client_out.members['network'] = 'udp'
        client = [Entity('socks', socks_port)], [client_out]
        server = [server_in], [Entity('direct')]
        if detour:
            server[0].append(Entity('socks', hop_port, 'hop-in'))
            client_out.detour = 'hop'
            client[1].append(Entity('socks', hop_port, 'hop'))
        binaries = (args.ours, args.sing_box) if direction == 'ours-to-go' else (args.sing_box, args.ours)
        with tempfile.TemporaryDirectory(prefix='vless-singmux-') as tmp:
            processes = []
            try:
                for name, binary, config in [('server', binaries[1], server), ('client', binaries[0], client)]:
                    path = write(pathlib.Path(tmp), name, binary == args.ours, *config)
                    log = stack.enter_context(open(pathlib.Path(tmp) / (name + '.log'), 'w+'))
                    processes.append((subprocess.Popen([binary, 'run', '-c', str(path)], stdout=log, stderr=log), log))
                for ready_port in [vless_port, *([hop_port] if detour else []), socks_port]:
                    deadline = time.monotonic() + 5
                    while True:
                        if any(proc.poll() is not None for proc, _ in processes):
                            raise RuntimeError('proxy exited during startup')
                        try:
                            with socket.create_connection(('127.0.0.1', ready_port), timeout=.2):
                                break
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise TimeoutError(f'listener {ready_port} did not start')
                            time.sleep(.05)
                with concurrent.futures.ThreadPoolExecutor(8) as pool:
                    for _ in range(2):
                        jobs = [pool.submit(exchange, socks_port, tcp_port, udp_ports, flow, args.udp_only) for flow in range(8)]
                        for job in jobs:
                            job.result()
            except BaseException:
                print('FAIL', label, flush=True)
                for proc, log in processes:
                    log.flush(); log.seek(0)
                    content = log.read()
                    with tempfile.NamedTemporaryFile(mode='w', prefix='vless-interop-failure-', suffix='.log', delete=False) as saved:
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


def go_client_resets(transport, protection, mux, detour, padding):
    """sing-box's client cancels its HTTP/2 stream before the request when it multiplexes over
    gRPC or over HTTP with TLS: the same cases fail with sing-box on both sides."""
    return bool(mux) and (transport == 'grpc' or (transport == 'http' and protection != 'plain'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ours', required=True)
    parser.add_argument('--sing-box', required=True)
    parser.add_argument('--quick', action='store_true', help='only sing-mux protocols over TCP')
    parser.add_argument('--udp-only', action='store_true', help='restrict outbound network to UDP and test datagrams')
    parser.add_argument('--socks-only', action='store_true')
    parser.add_argument('--start-at', help='resume at this exact case label after a failure')
    parser.add_argument('--match', help='run labels containing this text')
    args = parser.parse_args()
    args.ours = str(pathlib.Path(args.ours).resolve())
    args.sing_box = str(pathlib.Path(args.sing_box).resolve())
    check_sing_box(args.sing_box)
    cases = [('tcp', 'plain', mux, False, False) for mux in ['h2mux', 'smux', 'yamux']]
    if not args.quick:
        cases += [(transport, protection, mux, detour, padding)
                  for transport in ['tcp', 'ws', 'httpupgrade', 'grpc', 'http']
                  for protection in ['plain', 'tls']
                  for mux in [None, 'h2mux']
                  for detour, padding in [(False, False), (True, bool(mux))]]
        cases += [('tcp', 'reality', mux, True, bool(mux)) for mux in [None, 'h2mux', 'smux', 'yamux']]
        cases += [(transport, 'reality', mux, True, bool(mux)) for transport in ['ws', 'httpupgrade', 'grpc', 'http'] for mux in [None, 'h2mux']]
        cases += [('tcp', 'tls', mux, True, True) for mux in ['smux', 'yamux']]
    socks_cases = [(f'socks-uot-{version}', 'plain', None, False, False) for version in [1, 2]]
    cases = socks_cases if args.socks_only else cases + socks_cases
    cases = list(dict.fromkeys(cases))
    started = not args.start_at
    passed = skipped = 0
    for case in cases:
        for direction in ['ours-to-go', 'go-to-ours']:
            label = label_for(direction, *case)
            if label == args.start_at:
                started = True
            if not started or (args.match and args.match not in label):
                continue
            if direction == 'go-to-ours' and go_client_resets(*case):
                print('SKIP', label, '(sing-box 1.14 as the client resets the stream, against itself too)', flush=True)
                skipped += 1
                continue
            run(args, direction, *case)
            passed += 1
    if not passed and not skipped:
        parser.error('no matching cases')
    print(f'passed={passed} failed=0 skipped={skipped}', flush=True)


if __name__ == '__main__':
    main()
