"""A SOCKS5 client's UDP ASSOCIATE, for the socks scenario.

  socks5udp.py <server> <port> <username> <password> <target> <target port> <hex>
      prints "echoed" when the datagram came back, "silent" when nothing did
"""

import socket
import struct
import sys


def main(server, port, username, password, target, target_port, data):
    control = socket.create_connection((server, int(port)), timeout=3)
    control.sendall(bytes([5, 2, 0, 2]))
    if control.recv(2)[1] != 2:
        return "no-auth"
    auth = bytes([1, len(username)]) + username.encode() + bytes([len(password)]) + password.encode()
    control.sendall(auth)
    if control.recv(2)[1] != 0:
        return "refused"
    # The client's own address in the request: the server reads the address family from it.
    control.sendall(bytes([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))
    reply = control.recv(10)
    if reply[1] != 0:
        return "rejected"
    bind = (socket.inet_ntoa(reply[4:8]), struct.unpack(">H", reply[8:10])[0])
    if bind[0] == "0.0.0.0":
        bind = (control.getpeername()[0], bind[1])
    datagram = bytes([0, 0, 0, 1]) + socket.inet_aton(target) + struct.pack(">H", int(target_port)) + bytes.fromhex(data)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(2)
        udp.sendto(datagram, bind)
        try:
            udp.recv(65536)
            return "echoed"
        except socket.timeout:
            return "silent"
        finally:
            control.close()


if __name__ == "__main__":
    print(main(*sys.argv[1:]))
