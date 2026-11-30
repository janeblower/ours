"""DNS over HTTPS, for the DoH bench line and the e2e checks.

  doh.py serve <address> <port> <cert> <key>     an HTTPS DoH endpoint at /dns-query that
                                                 answers A queries for names under .example with
                                                 203.0.113.10, GET (base64url `dns` parameter)
                                                 and POST (application/dns-message) alike
  doh.py query <address> <queries> <seconds>     through a resolver at <address>:53, asks
                                                 <queries> a second for <seconds>; prints the
                                                 rate it got in queries a second
  doh.py check <address> <port> <name>           one POST query to the endpoint; prints the A
                                                 addresses of the answer, or its rcode

A resolver is asked rather than the endpoint because the gateway's own DoH client is what is
under test: the query goes to the resolver, which sends it over HTTPS to the endpoint.
"""

import base64
import http.server
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time

MIME = "application/dns-message"
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}


def read_name(message, at):
    labels = []
    while True:
        length = message[at]
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack("!H", message[at:at + 2])[0] & 0x3FFF
            labels.append(read_name(message, pointer)[0])
            return ".".join(labels), at + 2
        at += 1
        if length == 0:
            return ".".join(labels), at
        labels.append(message[at:at + length].decode())
        at += length


def answer(query):
    ident, flags = struct.unpack("!HH", query[:4])
    name, at = read_name(query, 12)
    qtype = struct.unpack("!H", query[at:at + 2])[0]
    question = query[12:at + 4]
    rcode, records = 0, b""
    if name.lower() == "nx.example":
        rcode = 3
    elif qtype == 1 and name.lower().endswith(".example"):
        records = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("203.0.113.10")
    count = 1 if records else 0
    header = struct.pack("!HHHHHH", ident, 0x8180 | (flags & 0x0100) | rcode, 1, count, 0, 0)
    return header + question + records


def query_name(name):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.rstrip(".").split("."))
    return labels + b"\x00"


class Endpoint(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, message):
        self.send_response(200)
        self.send_header("Content-Type", MIME)
        self.send_header("Content-Length", str(len(message)))
        self.end_headers()
        self.wfile.write(message)

    def do_GET(self):
        _, _, query = self.path.partition("?")
        found = dict(part.partition("=")[::2] for part in query.split("&") if part)
        encoded = found.get("dns", "")
        try:
            message = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        except ValueError:
            self.send_error(400)
            return
        self.reply(answer(message))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.reply(answer(self.rfile.read(length)))

    def log_message(self, format, *args):
        pass


def serve(address, port, cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    # The reference DoH client offers h2 and falls back to http/1.1; this endpoint speaks the
    # latter, so say so rather than leave ALPN unanswered.
    context.set_alpn_protocols(["http/1.1"])
    server = http.server.ThreadingHTTPServer((address, int(port)), Endpoint)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


def query(address, queries, seconds):
    """Asks <queries> a second for <seconds> and prints how many were answered a second.

    The answers are matched by ID against the whole burst, and a query that is not answered
    within the burst's wait is dropped rather than waited on: what is measured is what the
    gateway answered in the time it had, not what it eventually got to.
    """
    queries = int(queries)
    seconds = float(seconds)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.01)
    ident = 0
    answered = 0
    end = time.monotonic() + seconds
    # A fixed name keeps the resolver's cache warm: what is measured is the DNS client, not an
    # upstream lookup per query.
    labels = query_name("www.target.example")
    # A hundred ticks a second, each carrying its share of the asked rate.
    burst = max(queries // 100, 1)
    while time.monotonic() < end:
        waiting = set()
        for _ in range(burst):
            ident = (ident + 1) & 0xFFFF
            message = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)
            sock.sendto(message, (address, 53))
            waiting.add(ident)
        while waiting:
            try:
                reply, _ = sock.recvfrom(4096)
            except socket.timeout:
                break
            if len(reply) >= 12 and struct.unpack("!H", reply[:2])[0] in waiting:
                waiting.discard(struct.unpack("!H", reply[:2])[0])
                answered += 1
        time.sleep(0.01)
    print(f"{answered / seconds:.1f}")


def check(address, port, name):
    message = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + query_name(name) + struct.pack("!HH", 1, 1)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((address, int(port)), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname="example.com") as tls:
            request = (
                f"POST /dns-query HTTP/1.1\r\nHost: example.com\r\nContent-Type: {MIME}\r\n"
                f"Content-Length: {len(message)}\r\nConnection: close\r\n\r\n"
            ).encode()
            tls.sendall(request + message)
            reply = b""
            while True:
                data = tls.recv(65536)
                if not data:
                    break
                reply += data
    body = reply.split(b"\r\n\r\n", 1)[1]
    ident, flags, _, count = struct.unpack("!HHHH", body[:8])
    rcode = flags & 0xF
    if ident != 0x1234:
        return "wrong id"
    _, at = read_name(body, 12)
    at += 4
    addresses = []
    for _ in range(count):
        _, at = read_name(body, at)
        rtype, _, _, length = struct.unpack("!HHIH", body[at:at + 10])
        at += 10
        if rtype == 1:
            addresses.append(socket.inet_ntoa(body[at:at + 4]))
        at += length
    if rcode != 0 or not addresses:
        return RCODES.get(rcode, str(rcode))
    return " ".join(addresses)


if __name__ == "__main__":
    command, *args = sys.argv[1:]
    if command == "serve":
        serve(*args)
    else:
        try:
            print({"query": query, "check": check}[command](*args))
        except OSError as error:
            print(f"failed: {error}")
