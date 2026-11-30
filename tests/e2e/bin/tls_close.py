"""How a TLS server answers bytes of no client it knows, and how it ends the connection.

  tls_close.py <host> <port> <server name> <payload> [--tls12] [--show]
      completes the handshake, sends the payload and prints what followed in 3 s: the status
      line of the answer (`-` when none came), then `open` when the connection stayed open,
      else how TLS ended (`close_notify` or `eof` without it) and then how TCP did (`fin` or
      `rst`). `--show` prints the whole answer, with its `Date` masked, before that line.

  payloads: `garbage:<n>` n bytes of `x` with no line end; `line:<n>` the same ending in LF;
  `get` a GET of / for the server name; `get-close` the same with `Connection: close`
"""

import os
import re
import select
import socket
import ssl
import sys
import time


def tcp_end(fd):
    raw = socket.socket(fileno=os.dup(fd))
    try:
        raw.settimeout(1)
        return "fin" if raw.recv(1) == b"" else "data"
    except ConnectionResetError:
        return "rst"
    except socket.timeout:
        return "open"
    finally:
        raw.close()


def payload(kind, server_name):
    name, _, size = kind.partition(":")
    if name == "garbage":
        return b"x" * int(size)
    if name == "line":
        return b"x" * (int(size) - 1) + b"\n"
    if name in ("get", "get-close"):
        close = "Connection: close\r\n" if name == "get-close" else ""
        return f"GET / HTTP/1.1\r\nHost: {server_name}\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n{close}\r\n".encode()
    raise SystemExit(f"unknown payload {kind!r}")


def main(host, port, server_name, kind, *flags):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["http/1.1"])
    if "--tls12" in flags:
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    sock = socket.create_connection((host, int(port)), timeout=5)
    tls = context.wrap_socket(sock, server_hostname=server_name, suppress_ragged_eofs=False)
    tls.sendall(payload(kind, server_name))
    answer = b""
    end = "open"
    deadline = time.monotonic() + 3
    while True:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([tls], [], [], left)[0]:
            break
        tls.settimeout(max(deadline - time.monotonic(), 0.1))
        try:
            data = tls.recv(4096)
        except ssl.SSLEOFError:
            end = "eof " + tcp_end(tls.fileno())
            break
        except ConnectionResetError:
            end = "rst"
            break
        except socket.timeout:
            break
        if not data:
            # Whatever the TCP end is, it has come by the time the alert has; give it a moment.
            time.sleep(0.2)
            end = "close_notify " + tcp_end(tls.fileno())
            break
        answer += data
    if "--show" in flags:
        print(re.sub(rb"Date: [^\r]*", b"Date: <date>", answer).decode(errors="replace"))
    status = answer.split(b"\r\n", 1)[0].decode(errors="replace") if answer else "-"
    return f"{status} {end}"


if __name__ == "__main__":
    print(main(*sys.argv[1:]))
