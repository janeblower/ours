#!/usr/bin/env python3
"""A DNS server for the target and a client for checks, plain DNS over UDP and TCP.

    dns.py serve <address>                  answers A queries for names under .example with
                                            203.0.113.10, nx.example with NXDOMAIN
    dns.py query <server> <name> [tcp|ttl]  prints the A addresses of the answer, or its rcode;
                                            `ttl` asks over UDP and prints `ttl=<the lowest>`;
                                            DNS_TIMEOUT sets how long it waits, in seconds
    dns.py mdns <name>=<address>...         answers one-shot mDNS A queries (RFC 6762 §5.1)
                                            for the names, unicast to the asker
"""

import os
import socket
import struct
import sys
import threading

TIMEOUT = float(os.environ.get("DNS_TIMEOUT", "3"))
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
    rcode, answers = 0, b""
    if name.lower() == "nx.example":
        rcode = 3
    elif qtype == 1 and name.lower().endswith(".example"):
        answers = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("203.0.113.10")
    count = 1 if answers else 0
    header = struct.pack("!HHHHHH", ident, 0x8180 | (flags & 0x0100) | rcode, 1, count, 0, 0)
    return header + question + answers


def serve_udp(address):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, 53))
    while True:
        query, peer = sock.recvfrom(4096)
        sock.sendto(answer(query), peer)


def serve_tcp_client(conn):
    with conn:
        while True:
            head = conn.recv(2)
            if len(head) < 2:
                return
            length = struct.unpack("!H", head)[0]
            query = b""
            while len(query) < length:
                more = conn.recv(length - len(query))
                if not more:
                    return
                query += more
            reply = answer(query)
            conn.sendall(struct.pack("!H", len(reply)) + reply)


def serve(address):
    threading.Thread(target=serve_udp, args=(address,), daemon=True).start()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((address, 53))
    listener.listen()
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=serve_tcp_client, args=(conn,), daemon=True).start()


def serve_mdns(names):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", 5353))
    group = socket.inet_aton("224.0.0.251") + socket.inet_aton("0.0.0.0")
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group)
    while True:
        message, peer = sock.recvfrom(9000)
        ident, flags = struct.unpack("!HH", message[:4])
        if flags & 0x8000:
            continue
        name, at = read_name(message, 12)
        qtype = struct.unpack("!H", message[at:at + 2])[0]
        address = names.get(name.lower())
        if qtype != 1 or address is None:
            continue
        # The cache-flush bit is set, as a responder sets it on unique records.
        record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 0x8001, 120, 4) + socket.inet_aton(address)
        reply = struct.pack("!HHHHHH", ident, 0x8400, 1, 1, 0, 0) + message[12:at + 4] + record
        sock.sendto(reply, peer)


def query(server, name, transport):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.rstrip(".").split("."))
    message = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", 1, 1)
    if transport == "tcp":
        sock = socket.create_connection((server, 53), timeout=TIMEOUT)
        sock.sendall(struct.pack("!H", len(message)) + message)
        length = struct.unpack("!H", sock.recv(2))[0]
        reply = b""
        while len(reply) < length:
            reply += sock.recv(length - len(reply))
    else:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(TIMEOUT)
        sock.sendto(message, (server, 53))
        reply = sock.recv(4096)
    ident, flags, _, count = struct.unpack("!HHHH", reply[:8])
    rcode = flags & 0xF
    if ident != 0x1234:
        return "wrong id"
    _, at = read_name(reply, 12)
    at += 4
    addresses, ttls = [], []
    for _ in range(count):
        _, at = read_name(reply, at)
        rtype, _, ttl, length = struct.unpack("!HHIH", reply[at:at + 10])
        at += 10
        if rtype == 1:
            addresses.append(socket.inet_ntoa(reply[at:at + 4]))
            ttls.append(ttl)
        at += length
    if rcode != 0 or not addresses:
        return RCODES.get(rcode, str(rcode))
    if transport == "ttl":
        return f"ttl={min(ttls)}"
    return " ".join(addresses)


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(sys.argv[2])
    elif sys.argv[1] == "mdns":
        serve_mdns(dict(entry.lower().split("=", 1) for entry in sys.argv[2:]))
    else:
        try:
            print(query(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "udp"))
        except OSError as error:
            print("failed: %s" % error)
