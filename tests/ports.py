"""Loopback ports for tests to listen on, under the same lock files as `ours_testkit::free_port`."""

import fcntl
import os
import random
import socket
import tempfile

PORTS = 12000
_held = []


def free_port():
    """A port in 20000..32000, below the ephemeral range, that no other test holds."""
    directory = os.path.join(tempfile.gettempdir(), 'ours-test-ports-' + os.environ.get('USER', ''))
    os.makedirs(directory, exist_ok=True)
    start = random.randrange(PORTS)
    for step in range(PORTS):
        port = 20000 + (start + step) % PORTS
        lock = open(os.path.join(directory, f'{port}.lock'), 'a')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                with socket.socket(type=kind) as probe:
                    probe.bind(('127.0.0.1', port))
        except OSError:
            lock.close()
            continue
        _held.append(lock)
        return port
    raise RuntimeError('no free loopback port in 20000..32000')
