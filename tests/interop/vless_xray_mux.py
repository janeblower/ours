"""Xray's mux.cool over VLESS against Xray, in both directions.

Each case is a client with a SOCKS inbound and a VLESS outbound with Xray's mux, and a VLESS
server relaying through freedom/direct: ours against Xray each way, and ours against itself.
Eight flows run twice, each a 128 KiB TCP echo and UDP datagrams of 1, 1200 and 8000 bytes (Xray's
mux.cool carries 8 KiB at most); a server that is Xray must have seen mux.cool. Requires built binaries; uses only loopback.
"""
import argparse
import concurrent.futures
import contextlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from pair import HOST, Entity, write  # noqa: E402
from protocols_singbox import wait_ready  # noqa: E402
from vless_singbox import UUID, echo, exchange, port  # noqa: E402


def xray_server(listen):
    return {'log': {'loglevel': 'info'},
            'inbounds': [{'listen': HOST, 'port': listen, 'protocol': 'vless',
                          'settings': {'clients': [{'id': UUID}], 'decryption': 'none'}}],
            # Xray's freedom blackholes private addresses unless a final rule allows them.
            'outbounds': [{'protocol': 'freedom', 'settings': {'finalRules': [{'action': 'allow', 'ip': ['127.0.0.0/8']}]}}]}


def xray_client(socks_port, listen):
    return {'log': {'loglevel': 'info'},
            'inbounds': [{'listen': HOST, 'port': socks_port, 'protocol': 'socks', 'settings': {'udp': True, 'ip': HOST}}],
            'outbounds': [{'protocol': 'vless',
                           'settings': {'vnext': [{'address': HOST, 'port': listen, 'users': [{'id': UUID, 'encryption': 'none'}]}]},
                           'mux': {'enabled': True, 'concurrency': 4, 'xudpConcurrency': 4, 'xudpProxyUDP443': 'reject'}}]}


def run(args, direction):
    socks_port, listen = port(), port()
    client_bin, server_bin = {'ours-to-xray': (args.ours, args.xray), 'xray-to-ours': (args.xray, args.ours), 'ours-to-ours': (args.ours, args.ours)}[direction]
    with contextlib.ExitStack() as stack, tempfile.TemporaryDirectory(prefix='xray-mux-') as tmp:
        directory = pathlib.Path(tmp)
        if server_bin == args.xray:
            server = directory / 'server.json'
            server.write_text(json.dumps(xray_server(listen)))
        else:
            server = write(directory, 'server', True, [Entity('vless', listen, users=[{'name': 'user', 'uuid': UUID}])], [Entity('direct')])
        if client_bin == args.xray:
            client = directory / 'client.json'
            client.write_text(json.dumps(xray_client(socks_port, listen)))
        else:
            outbound = Entity('vless', listen, 'proxy', uuid=UUID, native={'mux': {'xray': {'concurrency': 4, 'xudp_concurrency': 4}}})
            client = write(directory, 'client', True, [Entity('socks', socks_port)], [outbound])
        tcp_port = stack.enter_context(echo())
        udp_ports = [stack.enter_context(echo(udp=True)) for _ in range(2)]
        processes = []
        try:
            for role, binary, path in [('server', server_bin, server), ('client', client_bin, client)]:
                log = stack.enter_context(open(directory / (role + '.log'), 'w+'))
                command = [binary, 'run', '-c', str(path)]
                processes.append((subprocess.Popen(command, stdout=log, stderr=log), log))
            wait_ready(processes, listen, 'tcp')
            wait_ready(processes, socks_port, 'tcp')
            with concurrent.futures.ThreadPoolExecutor(8) as pool:
                for _ in range(2):
                    for job in [pool.submit(exchange, socks_port, tcp_port, udp_ports, flow, False, (1, 1200, 8000)) for flow in range(8)]:
                        job.result()
            if server_bin == args.xray:
                log = processes[0][1]
                log.flush()
                log.seek(0)
                if 'v1.mux.cool' not in log.read():
                    raise AssertionError('the Xray server saw no mux.cool connection')
        except BaseException:
            print('FAIL', direction, flush=True)
            for _, log in processes:
                log.flush()
                log.seek(0)
                content = log.read()
                with tempfile.NamedTemporaryFile(mode='w', prefix='xray-mux-failure-', suffix='.log', delete=False) as saved:
                    saved.write(content)
                errors = [line for line in content.splitlines() if re.search(r'error|failed|invalid|refused', line, re.I)]
                print('Full log:', saved.name, flush=True)
                print('\n'.join(errors[-20:]) or content[-2000:], flush=True)
            raise
        finally:
            for process, _ in processes:
                process.terminate()
            for process, _ in processes:
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    print('PASS', direction, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ours', required=True)
    parser.add_argument('--xray', required=True)
    args = parser.parse_args()
    for direction in ['ours-to-xray', 'xray-to-ours', 'ours-to-ours']:
        run(args, direction)
    print('3 cases passed')


if __name__ == '__main__':
    main()
