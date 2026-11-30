"""The server side of simple-obfs (`obfs-server`), for the `obfs-local` plugin of a client.

`http` takes a WebSocket upgrade whose body is the first data and answers `101`; `tls` takes the
data from a ClientHello's session ticket and from application data records, and answers with a
ServerHello, a ChangeCipherSpec and records. What is left goes to `upstream` and back.
"""
import contextlib
import os
import socket
import struct
import threading


def read_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return bytes(data)


def http_request(client):
    head = bytearray()
    while b'\r\n\r\n' not in head:
        chunk = client.recv(4096)
        if not chunk:
            raise EOFError
        head.extend(chunk)
    end = head.index(b'\r\n\r\n') + 4
    lines = head[:end].decode('latin-1').split('\r\n')
    length = next(int(line.split(':', 1)[1]) for line in lines if line.lower().startswith('content-length:'))
    # The body is the first data; bytes past it were written after the request and go up as
    # they are.
    data = bytes(head[end:])
    if len(data) < length:
        data += read_exact(client, length - len(data))
    return data


def ticket(hello):
    """The session ticket of a ClientHello record: what simple-obfs carries the first data in."""
    at = 5 + 4 + 2 + 32
    at += 1 + hello[at]
    at += 2 + struct.unpack('!H', hello[at:at + 2])[0]
    at += 1 + hello[at]
    end = at + 2 + struct.unpack('!H', hello[at:at + 2])[0]
    at += 2
    while at < end:
        kind, size = struct.unpack('!HH', hello[at:at + 4])
        if kind == 0x23:
            return hello[at + 4:at + 4 + size]
        at += 4 + size
    raise ValueError('no session ticket')


def records(client, upstream):
    """Application data records from the client, unwrapped."""
    while True:
        try:
            head = read_exact(client, 5)
        except EOFError:
            break
        upstream.sendall(read_exact(client, struct.unpack('!H', head[3:5])[0]))
    with contextlib.suppress(OSError):
        upstream.shutdown(socket.SHUT_WR)


def server_hello():
    extensions = b'\xff\x01\x00\x01\x00' + b'\x00\x17\x00\x00' + b'\x00\x0b\x00\x02\x01\x00'
    hello = b'\x03\x03' + os.urandom(32) + b'\x20' + os.urandom(32) + b'\xc0\x2f\x00' + struct.pack('!H', len(extensions)) + extensions
    body = b'\x02\x00' + struct.pack('!H', len(hello)) + hello
    assert len(body) == 91
    return b'\x16\x03\x01' + struct.pack('!H', len(body)) + body + b'\x14\x03\x03\x00\x01\x01'


def serve(client, mode, upstream_port):
    with client, socket.create_connection(('127.0.0.1', upstream_port)) as upstream:
        if mode == 'http':
            upstream.sendall(http_request(client))
            answer = (b'HTTP/1.1 101 Switching Protocols\r\nServer: nginx/1.18.0\r\nUpgrade: websocket\r\n'
                      b'Connection: Upgrade\r\nSec-WebSocket-Accept: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n')
            down = threading.Thread(target=pipe, args=(upstream, client, answer, False), daemon=True)
            down.start()
            pipe(client, upstream, b'', False)
            down.join()
            return
        head = read_exact(client, 5)
        hello = head + read_exact(client, struct.unpack('!H', head[3:5])[0])
        upstream.sendall(ticket(hello))
        down = threading.Thread(target=pipe, args=(upstream, client, server_hello(), True), daemon=True)
        down.start()
        records(client, upstream)
        down.join()


def pipe(source, target, head, records):
    """Copies `source` to `target`, `head` going with the first data; with `records`, as TLS
    application data."""
    try:
        while chunk := source.recv(16384):
            if records:
                chunk = b'\x17\x03\x03' + struct.pack('!H', len(chunk)) + chunk
            target.sendall(head + chunk)
            head = b''
    except OSError:
        pass
    with contextlib.suppress(OSError):
        target.shutdown(socket.SHUT_WR)


@contextlib.contextmanager
def obfs_server(mode, listen, upstream_port):
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('127.0.0.1', listen))
    sock.listen()
    stopped = threading.Event()

    def guarded(client):
        with contextlib.suppress(OSError, EOFError, ValueError):
            serve(client, mode, upstream_port)

    def accept():
        while not stopped.is_set():
            try:
                client, _ = sock.accept()
            except OSError:
                break
            threading.Thread(target=guarded, args=(client,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    try:
        yield listen
    finally:
        stopped.set()
        sock.close()
