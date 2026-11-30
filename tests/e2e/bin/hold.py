"""Idle TCP connections for memory measurements.

  hold.py serve <address> <port>            accept connections and keep them open
  hold.py connect <address> <port> <count> [source...]
                                            open <count> connections, print "ready <count>",
                                            hold. Each connection binds the next of <source>,
                                            round-robin: the client's secondary addresses let
                                            one namespace hold more ports than one address has.
  hold.py watch <address> <port>            open one connection, print "open", then "closed" once
                                            the other side closes it

The sockets of `connect` are raw and never read: the peer sends nothing, so an asyncio stream's
reader and writer per connection would only cost memory on the client holding fifty thousand of
them.
"""

import asyncio
from collections import Counter
import os
from pathlib import Path
import socket
import sys

# A burst of thousands of SYNs overflows accept queues; a few hundred at a time does not.
BATCH = int(os.environ.get("HOLD_BATCH", "500"))
if BATCH <= 0:
    raise ValueError("HOLD_BATCH must be positive")
PAYLOAD_SIZE = int(os.environ.get("HOLD_BYTES", "24"))
if PAYLOAD_SIZE < 24:
    raise ValueError("HOLD_BYTES must be at least 24")
MEMORY_FLOOR_KIB = int(os.environ.get("HOLD_MEMORY_FLOOR_KIB", "1048576"))
if MEMORY_FLOOR_KIB < 0:
    raise ValueError("HOLD_MEMORY_FLOOR_KIB must be nonnegative")
# The kernel's own listen backlog caps this; `serve` asks for the most a namespace can take.
BACKLOG = 65535


async def serve(address, port):
    async def hold(reader, writer):
        try:
            while data := await reader.read(4096):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(hold, address, int(port), backlog=BACKLOG)
    await server.serve_forever()


async def connect(address, port, count, *sources):
    count = int(count)
    loop = asyncio.get_running_loop()
    held = []
    failures = Counter()
    async def confirmed(sock):
        await loop.sock_connect(sock, (address, int(port)))
        # Complete lazy protocol handshakes and prove that the target, rather than
        # just the transparent listener, has accepted this particular connection.
        token = b"ours-hold-" + os.urandom(14) + bytes(PAYLOAD_SIZE - 24)
        await loop.sock_sendall(sock, token)
        reply = bytearray()
        while len(reply) < len(token):
            data = await loop.sock_recv(sock, len(token) - len(reply))
            if not data:
                raise EOFError("target closed before confirmation")
            reply.extend(data)
        if reply != token:
            raise ValueError("target confirmation mismatch")
    for start in range(0, count, BATCH):
        if MEMORY_FLOOR_KIB and Path("/proc/meminfo").exists():
            available = int(next(line for line in Path("/proc/meminfo").read_text().splitlines()
                                 if line.startswith("MemAvailable:")).split()[1])
            if available < MEMORY_FLOOR_KIB:
                failures["MemAvailableBelowFloor"] += count - len(held)
                print(f"memory guard: MemAvailable={available} KiB < {MEMORY_FLOOR_KIB} KiB", file=sys.stderr, flush=True)
                break
        batch = []
        for index in range(start, min(start + BATCH, count)):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # Fit the confirmation without send/receive window deadlocks. Peer
            # buffers are outside proxy RSS; empty held sockets retain no payload.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, max(4096, PAYLOAD_SIZE))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, max(4096, PAYLOAD_SIZE))
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.setblocking(False)
            if sources:
                sock.bind((sources[index % len(sources)], 0))
            batch.append(sock)
        results = await asyncio.gather(
            *(asyncio.wait_for(confirmed(sock), 30) for sock in batch), return_exceptions=True
        )
        for sock, result in zip(batch, results):
            if isinstance(result, BaseException):
                failures[type(result).__name__] += 1
                sock.close()
            else:
                held.append(sock)
    # A connection that failed is not hidden: the bench divides by the count it asked for, and a
    # silent short count would read as a smaller per-connection cost.
    print(f"ready {len(held)}" + ("" if len(held) == count else f" of {count}"), flush=True)
    if failures:
        print(f"unconfirmed connections: {dict(failures)}", file=sys.stderr, flush=True)
    await asyncio.Event().wait()


async def watch(address, port):
    reader, _ = await asyncio.open_connection(address, int(port))
    print("open", flush=True)
    await reader.read()
    print("closed", flush=True)


if __name__ == "__main__":
    command, *args = sys.argv[1:]
    asyncio.run({"serve": serve, "connect": connect, "watch": watch}[command](*args))
