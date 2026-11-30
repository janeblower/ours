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
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.settimeout(5)
            peer.connect(address)
            for round_id in range(16):
                # Equal lengths exercise GSO; mixed lengths expose accidental concatenation.
                sizes = [1200] * 8 if round_id % 2 == 0 else [1, 17, 64, 257, 511, 800, 1100, 1280]
                packets = [bytes([index, round_id, i])[:min(size, 3)] + bytes([i]) * max(0, size - 3) for i, size in enumerate(sizes)]
                for packet in packets:
                    peer.send(packet)
                expected = set(packets)
                for _ in packets:
                    received = peer.recv(65535)
                    if received not in expected:
                        raise RuntimeError('payload mismatch, duplicate or merged datagrams')
                    expected.remove(received)
                if expected:
                    raise RuntimeError('missing datagrams')
    for clients in [1, 8]:
        with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as executor:
            list(executor.map(flow, range(clients)))
    print('verified')
if __name__ == '__main__':
    main()
