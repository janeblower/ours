"""The UDP echo of the e2e target keeps the order of a client's datagrams."""
import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path

ECHO = Path(__file__).resolve().parent / "e2e/bin/udp_batch.py"


class Echo(unittest.TestCase):
    def test_an_empty_datagram_does_not_overtake_the_data(self):
        """`socat -` ends its input with an empty datagram and stops at the first empty reply."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as free:
            free.bind(("127.0.0.1", 0))
            address = free.getsockname()
        server = subprocess.Popen([sys.executable, ECHO, "echo", address[0], str(address[1])])
        self.addCleanup(server.wait)
        self.addCleanup(server.kill)
        for flow in range(200):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(5)
                client.connect(address)
                deadline = time.monotonic() + 5
                while True:
                    try:
                        client.send(b"ping")
                        client.send(b"")
                        replies = [client.recv(64), client.recv(64)]
                        break
                    except ConnectionRefusedError:
                        # Python has not bound the socket yet.
                        self.assertLess(time.monotonic(), deadline, "the echo did not start")
                        time.sleep(0.02)
                self.assertEqual(replies, [b"ping", b""], f"flow {flow}")


if __name__ == "__main__":
    unittest.main()
