"""An HTTP/1 probe of a transport's server, as an active prober would send it.

  http_probe.py <host> <port> <server name or -> <request>
      sends the request (`\\r\\n` written as such), over TLS when a server name is given, and
      prints what came back on one line with CR and LF shown as `\\r` and `\\n`, then `<open>` if
      the server kept the connection a second after its answer or `<closed>` if it closed it.
      A well-formed `Date` value is shown as `<date>`, so answers compare across runs.
"""

import re
import socket
import ssl
import sys

DATE = re.compile(rb"(\r\nDate: )(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d\d (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d\d:\d\d:\d\d GMT\r\n")


def main(host, port, server_name, request):
    sock = socket.create_connection((host, int(port)), timeout=5)
    if server_name != "-":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(["http/1.1"])
        sock = context.wrap_socket(sock, server_hostname=server_name)
    sock.sendall(request.replace("\\r", "\r").replace("\\n", "\n").encode())
    data = b""
    state = "<open>"
    try:
        while len(data) < 4096:
            chunk = sock.recv(4096)
            if not chunk:
                state = "<closed>"
                break
            data += chunk
            sock.settimeout(1)
    except (socket.timeout, TimeoutError):
        pass
    except (ssl.SSLError, ConnectionError):
        state = "<closed>"
    sock.close()
    data = DATE.sub(rb"\1<date>\r\n", data)
    text = data.decode("latin-1").replace("\r", "\\r").replace("\n", "\\n")
    print(f"{text} {state}" if text else state)


if __name__ == "__main__":
    main(*sys.argv[1:])
