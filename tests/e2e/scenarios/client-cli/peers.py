"""Starts sing-box as three clients of the endpoint, each with a mixed inbound: the one `ours
client add` printed on 1081, and with its settings but their own keys and addresses, and no pre-shared
key, the laptop on 1082 and the removed tablet on 1083. Returns once all three listen."""

import json
import socket
import subprocess
import sys
import time

with open("/run/proxy/new.json") as file:
    added = json.load(file)
peer, = added["peers"]
written = {"peers": [{name: value for name, value in peer.items() if name != "pre_shared_key"}]}
clients = [
    (1081, {}),
    (1082, {**written, "private_key": "AHp3+5q2LNW82fV5ysRhFgcryBcm3BsMoIKhCs2hIVU=", "address": ["10.8.0.2/32"]}),
    (1083, {**written, "private_key": "GD2u1DgKCg/ICR+Y6vT8CuszSGeCIANO087CS2EPI0U=", "address": ["10.8.0.3/32"]}),
]
for port, own in clients:
    path = f"/run/proxy/peer-{port}"
    with open(f"{path}.json", "w") as file:
        json.dump({
            "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": port}],
            "endpoints": [{**added, **own}],
            "route": {"final": added["tag"]},
        }, file)
    with open(f"{path}.log", "w") as log:
        subprocess.Popen(["sing-box", "run", "-c", f"{path}.json"], stdout=log, stderr=log)
deadline = time.monotonic() + 10
for port, _ in clients:
    while True:
        try:
            socket.create_connection(("127.0.0.1", port)).close()
            break
        except ConnectionRefusedError:
            if time.monotonic() > deadline:
                sys.exit(f"sing-box does not listen on {port}, see /run/proxy/peer-{port}.log")
            time.sleep(0.1)
