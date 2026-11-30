"""A server that tells a fallback scenario which rule a connection reached.

  answer.py <address> <port> <name>   answers the first request with an HTTP response whose
                                      body is the name
  answer.py <address> <port> echo     sends back whatever comes, a PROXY header included
"""

import socket
import sys
import threading


def serve(conn, name):
    with conn:
        conn.settimeout(10)
        try:
            data = conn.recv(4096)
            if not data:
                return
            if name != "echo":
                body = name.encode() + b"\n"
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
                return
            while data:
                conn.sendall(data)
                data = conn.recv(4096)
        except OSError:
            pass


def main(address, port, name):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((address, int(port)))
    listener.listen(64)
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=serve, args=(conn, name), daemon=True).start()


if __name__ == "__main__":
    main(*sys.argv[1:])
