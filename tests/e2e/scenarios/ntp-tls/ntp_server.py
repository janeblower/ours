# An SNTP server whose clock reads June 2030, the only year the scenario's certificates are
# valid in: python3 ntp_server.py <address> <port>.
import socket
import struct
import sys
import time

NTP_UNIX = 2208988800
START = 1906502400  # 2030-06-01T00:00:00Z
began = time.monotonic()


def stamp(seconds):
    whole = int(seconds)
    return struct.pack("!II", whole + NTP_UNIX, int((seconds - whole) * (1 << 32)))


sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((sys.argv[1], int(sys.argv[2])))
while True:
    request, peer = sock.recvfrom(512)
    if len(request) < 48:
        continue
    now = START + time.monotonic() - began
    header = struct.pack("!BBbbII4s", 0x24, 1, 4, -20, 0, 0, b"GPS\0")
    sock.sendto(header + stamp(now - 1) + request[40:48] + stamp(now) + stamp(now), peer)
