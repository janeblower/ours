"""Probes for routing decisions, printing what came back.

  probe.py tls <address> <port> <server name>   a TLS handshake: "reset" if the connection was
                                                reset, "answered" if anything else came back
  probe.py stream <address> <port> <hex>        sends bytes: "answered" if data came back,
                                                "closed" if the connection was reset or closed
  probe.py refused <address> <port> <hex>       sends bytes and reads to the end: "refused" if the
                                                connection ended with nothing but TLS alerts,
                                                "answered" if anything else came back, "open" if
                                                it did not end
  probe.py udp <address> <port> <hex>           sends a datagram: "echoed" or "silent"
"""

import socket
import ssl
import sys


def tls(address, port, server_name):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((address, int(port)), timeout=3) as sock:
        try:
            context.wrap_socket(sock, server_hostname=server_name)
        except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError):
            return "reset"
        except ssl.SSLError as error:
            return "reset" if "reset" in str(error).lower() else "answered"
    return "answered"


def stream(address, port, data):
    with socket.create_connection((address, int(port)), timeout=3) as sock:
        try:
            sock.sendall(bytes.fromhex(data))
            return "answered" if sock.recv(1) else "closed"
        except (ConnectionResetError, BrokenPipeError):
            return "closed"


def refused(address, port, data):
    reply = b""
    with socket.create_connection((address, int(port)), timeout=3) as sock:
        try:
            sock.sendall(bytes.fromhex(data))
            while chunk := sock.recv(4096):
                reply += chunk
        except (ConnectionResetError, BrokenPipeError):
            pass
        except socket.timeout:
            return "open"
    while reply[:1] == b"\x15" and len(reply) >= 5:
        reply = reply[5 + int.from_bytes(reply[3:5], "big"):]
    return "refused" if not reply else "answered"


def udp(address, port, data):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.sendto(bytes.fromhex(data), (address, int(port)))
        try:
            sock.recv(65536)
            return "echoed"
        except socket.timeout:
            return "silent"


if __name__ == "__main__":
    command, *args = sys.argv[1:]
    print({"tls": tls, "stream": stream, "refused": refused, "udp": udp}[command](*args))
