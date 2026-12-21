#!/usr/bin/env python3
"""Datagram-preserving echo and verified binary bursts; unlike a stream cat behind socat."""
import concurrent.futures
import socket
import sys

def main():
    mode, host, port = sys.argv[1:4]
    address = (host, int(port))
    if mode == 'echo':
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            peer.bind(address)
            while True:
                payload, source = peer.recvfrom(65535)
                peer.sendto(payload, source)
    def flow(index):
        # UDP may lose a datagram under a burst, the reference proxy too; corrupted, merged or
        # duplicated ones fail at once, and losses only past a small share.
        sent, lost, earlier = 0, 0, set()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.settimeout(2)
            peer.connect(address)
            # The proxy may drop what arrives while it still opens the flow's session; the
            # bursts check boundaries, not that setup.
            hello = b'hello' + bytes([index])
            for attempt in range(5):
                peer.send(hello)
                try:
                    if peer.recv(65535) == hello:
                        break
                except socket.timeout:
                    pass
            else:
                raise RuntimeError(f'client {index}: no echo to open the flow')
            earlier.add(hello)
            for round_id in range(16):
                # Equal lengths exercise GSO; mixed lengths expose accidental concatenation.
                sizes = [1200] * 8 if round_id % 2 == 0 else [1, 17, 64, 257, 511, 800, 1100, 1280]
                packets = [bytes([index, round_id, i])[:min(size, 3)] + bytes([i]) * max(0, size - 3) for i, size in enumerate(sizes)]
                for packet in packets:
                    peer.send(packet)
                sent += len(packets)
                expected = set(packets)
                while expected:
                    try:
                        received = peer.recv(65535)
                    except socket.timeout:
                        lost += len(expected)
                        break
                    if received in expected:
                        expected.remove(received)
                    elif received not in earlier:
                        raise RuntimeError(f'client {index}, round {round_id}: a {len(received)}-byte datagram that was not sent, or a duplicate')
                earlier.update(packets)
        if lost * 50 > sent:
            raise RuntimeError(f'client {index}: {lost} of {sent} datagrams lost')
    def start(index):
        # A burst on a flow nobody opened: what reaches it while its session opens must not be lost.
        packets = [bytes([index, i]) * 600 for i in range(8)]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.settimeout(2)
            peer.connect(address)
            for packet in packets:
                peer.send(packet)
            expected = set(packets)
            while expected:
                try:
                    expected.discard(peer.recv(65535))
                except socket.timeout:
                    break
        return packets[0] not in expected, len(packets) - len(expected)
    if mode == 'start':
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            flows = list(executor.map(start, range(8)))
        print(f'first={sum(first for first, _ in flows)}/8 burst={sum(got for _, got in flows)}/64')
        return
    for clients in [1, 8]:
        with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as executor:
            list(executor.map(flow, range(clients)))
    print('verified')
if __name__ == '__main__':
    main()
