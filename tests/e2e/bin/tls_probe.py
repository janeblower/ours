"""A TLS client that speaks no proxy protocol, for the fallback scenarios.

  tls_probe.py <host> <port> <server name> <alpn or -> <request>
      sends the request (`\\r\\n` written as such) and prints what came back: the body of an
      HTTP response, or the bytes as they are with CR and LF shown as `\\r` and `\\n`
"""

import socket
import ssl
import sys


def main(host, port, server_name, alpn, request):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if alpn != "-":
        context.set_alpn_protocols(alpn.split(","))
    with context.wrap_socket(socket.create_connection((host, int(port)), timeout=5), server_hostname=server_name) as tls:
        tls.sendall(request.replace("\\r", "\r").replace("\\n", "\n").encode())
        data = b""
        try:
            while len(data) < 4096:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                data += chunk
                # An echo never closes: what it sends back has come once it falls silent.
                tls.settimeout(1)
        except (socket.timeout, ssl.SSLError, ConnectionError):
            pass
    if data.startswith(b"HTTP/") and b"\r\n\r\n" in data:
        return data.split(b"\r\n\r\n", 1)[1].decode(errors="replace").strip()
    return data.decode(errors="replace").replace("\r", "\\r").replace("\n", "\\n")


if __name__ == "__main__":
    print(main(*sys.argv[1:]))
