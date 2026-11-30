#!/usr/bin/env python3
"""Verify complete binary UDP replies and their SOCKS source address over the MTU testbed."""
import socket
import struct
import sys


def exact(conn, count):
    data = b''
    while len(data) < count:
        chunk = conn.recv(count - len(data))
        if not chunk:
            raise RuntimeError('short SOCKS reply')
        data += chunk
    return data


def address(host, port):
    try:
        encoded = b'\x01' + socket.inet_aton(host)
    except OSError:
        encoded = b'\x03' + bytes([len(host)]) + host.encode()
    return encoded + struct.pack('!H', port)


def probe(proxy, port, host, size):
    with socket.create_connection((proxy, port), timeout=3) as control:
        control.sendall(b'\x05\x01\x00')
        assert exact(control, 2) == b'\x05\x00'
        control.sendall(b'\x05\x03\x00' + address('0.0.0.0', 0))
        reply = exact(control, 10)
        assert reply[:4] == b'\x05\x00\x00\x01', reply
        relay = (socket.inet_ntoa(reply[4:8]), struct.unpack('!H', reply[8:10])[0])
        if relay[0] == '0.0.0.0':
            relay = (proxy, relay[1])
        payload = bytes((i * 37 + 11) % 256 for i in range(size))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(2)
            udp.sendto(b'\x00\x00\x00' + address(host, 9001) + payload, relay)
            try:
                data, sender = udp.recvfrom(65535)
            except socket.timeout:
                return 'silent'
            assert sender[1] == relay[1], (sender, relay)
            assert data[:3] == b'\x00\x00\x00'
            if data[3] == 1:
                source, offset = socket.inet_ntoa(data[4:8]), 8
            elif data[3] == 3:
                length = data[4]
                source, offset = data[5:5 + length].decode(), 5 + length
            else:
                raise RuntimeError('unexpected SOCKS address family')
            assert struct.unpack('!H', data[offset:offset+2])[0] == 9001
            assert data[offset+2:] == payload, 'truncated or corrupt UDP payload'
            return source


if __name__ == '__main__':
    if sys.argv[1] == 'raw':
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(2)
            payload = bytes((i * 37 + 11) % 256 for i in range(int(sys.argv[4])))
            udp.sendto(payload, (sys.argv[2], int(sys.argv[3])))
            try:
                data, sender = udp.recvfrom(65535)
                assert data == payload, 'truncated or corrupt UDP payload'
                assert sender == (sys.argv[2], int(sys.argv[3])), sender
                print(sender[0])
            except socket.timeout:
                print('silent')
    else:
        print(probe(sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])))
