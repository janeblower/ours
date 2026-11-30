#!/usr/bin/env python3
"""Useful verified UDP echoes while another flow sends a sustained, paced flood."""
import json
import socket
import struct
import sys
import threading
import time


def main():
    host = sys.argv[1]
    duration = float(sys.argv[2]) if len(sys.argv) > 2 else 3
    stop = threading.Event()
    counters = {"flood_sent": 0, "flood_send_errors": 0}

    def flood():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.setblocking(False)
            while not stop.is_set():
                for _ in range(32):
                    try:
                        peer.sendto(b"x" * 1200, (host, 9001))
                        counters["flood_sent"] += 1
                    except OSError:
                        counters["flood_send_errors"] += 1
                stop.wait(.001)

    thread = threading.Thread(target=flood)
    times = []
    sent, received = 0, 0
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.settimeout(.3)
            peer.connect((host, 9000))
            # Establish the useful flow before starting overload.
            peer.send(b"warmup")
            if peer.recv(65535) != b"warmup":
                raise RuntimeError("warmup payload mismatch")
            thread.start()
            start = time.monotonic()
            while time.monotonic() - start < duration:
                payload = struct.pack("!Q", sent) + b"useful" * 8
                begin = time.monotonic_ns()
                peer.send(payload)
                sent += 1
                try:
                    reply = peer.recv(65535)
                    if reply != payload:
                        raise RuntimeError("useful datagram corrupted, duplicated or reordered")
                    received += 1
                    times.append((time.monotonic_ns() - begin) / 1e6)
                except socket.timeout:
                    pass
                stop.wait(max(0, start + sent * .02 - time.monotonic()))
    finally:
        stop.set()
        if thread.ident:
            thread.join(timeout=2)
    ordered = sorted(times)
    result = {**counters, "duration_s": duration, "useful_sent": sent, "useful_received": received,
              "latency_ms": {str(p): ordered[min(len(ordered)-1, int((len(ordered)-1)*p/100))] if ordered else None for p in (50,95,99)}}
    result["pass"] = sent == received and sent >= duration * 40 and counters["flood_sent"] >= duration * 1000
    print(json.dumps(result))
    if not result["pass"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
