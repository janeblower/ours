#!/usr/bin/env python3
"""Every browser scenario of tests/dashboard, each against a fresh process of its own and a
private Chromium profile: the live dashboard of OURS_BINARY, or demo.py for the demo ones."""
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
import unittest

import test_admin

HERE = Path(__file__).resolve().parent
LONG = 'exit-' + 'x' * 57


def long_names(proxy):
    """An outbound whose name is longer than any column it is shown in."""
    return (test_admin.config(proxy)
            .replace('  B:\n    direct:\n', f'  B:\n    direct:\n  {LONG}:\n    direct:\n')
            .replace('members: [A, B]', f'members: [A, B, {LONG}]')
            .replace('default: A', f'default: {LONG}'))


def blocking(proxy):
    """A rule that rejects one domain, for the texts of a refused connection."""
    return test_admin.config(proxy).replace(
        '  final:', '    - match:\n        domain_suffix: blocked.test\n      to: block\n  final:')


def password_hash():
    """The hash of the password `secret`."""
    return subprocess.run([test_admin.BINARY, 'generate', 'password-hash'], input='secret\n',
                          capture_output=True, text=True, check=True).stdout.strip().splitlines()[-1]


def with_users(proxy):
    """`admin.users`: an admin and a metrics scraper, both with the password `secret`."""
    hashed = password_hash()
    users = ''.join(f'    - username: {name}\n      password_hash: "{hashed}"\n      role: {role}\n'
                    for name, role in (('admin', 'admin'), ('prom', 'metrics')))
    return test_admin.config(proxy) + '\nadmin:\n  users:\n' + users


class Units(unittest.TestCase):
    def test_units(self):
        for lang in ('ru', 'en'):
            with self.subTest(lang=lang):
                result = subprocess.run(['node', HERE / 'units.mjs', lang], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stdout)


class Browser(unittest.TestCase):
    def setUp(self):
        chromium = os.environ.get('CHROMIUM_BINARY') or next(
            (path for name in ('chromium', 'chromium-browser', 'google-chrome')
             if (path := shutil.which(name))), None
        )
        if not chromium:
            raise RuntimeError('Set CHROMIUM_BINARY to the path of a Chromium executable')
        # Chromium's helpers may still write to the profile while it is removed.
        self.temp = Path(self.enterContext(TemporaryDirectory(prefix='ours-browser-', ignore_cleanup_errors=True)))
        profile = self.temp / 'chromium'
        log = self.enterContext((self.temp / 'chrome.log').open('w+'))
        chrome = subprocess.Popen(
            [chromium, '--headless', '--no-first-run', '--remote-debugging-port=0',
             f'--user-data-dir={profile}', 'about:blank'],
            stdout=log, stderr=log,
        )
        self.addCleanup(self.stop, chrome)
        # The first start on a CI runner reads Chromium from a cold disk.
        for _ in range(1200):
            if chrome.poll() is not None:
                break
            try:
                port, *_ = (profile / 'DevToolsActivePort').read_text().splitlines()
            except (FileNotFoundError, ValueError):
                time.sleep(.05)
            else:
                self.cdp = f'http://127.0.0.1:{int(port)}/json'
                return
        log.seek(0)
        raise RuntimeError('Chromium did not provide a CDP port\n' + log.read())

    @staticmethod
    def stop(process):
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    def echo(self):
        """A TCP echo server for the connections a scenario looks at; its port."""
        server = socket.create_server(('127.0.0.1', 0))
        self.addCleanup(server.close)

        def serve():
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    return
                threading.Thread(target=exchange, args=(conn,), daemon=True).start()

        def exchange(conn):
            with conn:
                while data := conn.recv(65536):
                    conn.sendall(data)
        threading.Thread(target=serve, daemon=True).start()
        return server.getsockname()[1]

    def connect(self, proxy, port, host=None):
        """A SOCKS5 connection through `proxy` to 127.0.0.1:port, or to the domain `host`;
        None if the proxy refused it."""
        conn = socket.create_connection(('127.0.0.1', proxy), timeout=3)
        self.addCleanup(conn.close)
        conn.sendall(b'\x05\x01\x00')
        self.assertEqual(conn.recv(2), b'\x05\x00')
        address = (b'\x01\x7f\x00\x00\x01' if host is None
                   else b'\x03' + bytes([len(host)]) + host.encode())
        conn.sendall(b'\x05\x01\x00' + address + port.to_bytes(2, 'big'))
        try:
            reply = conn.recv(10)
        except OSError:
            reply = b''
        if len(reply) < 2 or reply[1] != 0:
            return None
        conn.sendall(b'dashboard-payload')
        self.assertEqual(conn.recv(128), b'dashboard-payload')
        return conn

    def live(self, make=test_admin.config):
        """`ours run --dashboard` with the configuration `make(proxy)`: its URL, process and
        proxy port."""
        admin, proxy = test_admin.port(), test_admin.port()
        text = make(proxy)
        path = self.temp / 'config.yaml'
        path.write_text('# written by hand\n' + text)
        log = self.enterContext((self.temp / 'ours.log').open('w+'))
        env = {key: value for key, value in os.environ.items() if key != 'JOURNAL_STREAM'}
        process = subprocess.Popen(
            [test_admin.BINARY, 'run', '-c', str(path), '--dashboard', f'127.0.0.1:{admin}'],
            stdout=log, stderr=log, env=env)
        self.addCleanup(self.stop, process)
        token = None
        for _ in range(200):
            log.seek(0)
            printed = log.read()
            if match := re.search(r'#token=([a-f0-9]{64})', printed):
                token = match[1]
                break
            # With admin.users there is no token: the line names the address only.
            if 'admin:\n  users:' in text and 'Dashboard:' in printed:
                break
            if process.poll() is not None:
                break
            time.sleep(.05)
        else:
            log.seek(0)
            raise RuntimeError('the dashboard did not start\n' + log.read())
        if process.poll() is not None:
            log.seek(0)
            raise RuntimeError('ours exited\n' + log.read())
        url = f'http://127.0.0.1:{admin}/' + (f'#token={token}' if token else '')
        return url, process, proxy

    def demo(self, config):
        """demo.py with `config`: its URL."""
        log = self.enterContext((self.temp / 'demo.log').open('w+'))
        process = subprocess.Popen(
            [sys.executable, '-B', str(HERE / 'demo.py'), '--binary', test_admin.BINARY,
             '--config', str(HERE / config), '--port', str(test_admin.port())],
            stdout=log, stderr=log)
        self.addCleanup(self.stop, process)
        for _ in range(400):
            log.seek(0)
            if match := re.search(r'(http://\S+)', log.read()):
                return match[1]
            if process.poll() is not None:
                break
            time.sleep(.05)
        log.seek(0)
        raise RuntimeError('the demo did not start\n' + log.read())

    def run_scenario(self, name, url, env=()):
        url_file = self.temp / 'url'
        url_file.write_text(url)
        subprocess.run(
            ['node', HERE / name],
            env={**os.environ, 'CDP_URL': self.cdp, 'DASHBOARD_URL_FILE': str(url_file),
                 'ARTIFACT_DIR': str(self.temp / 'artifacts'), **dict(env)},
            check=True, timeout=120,
        )

    def scenario(self, name, make=test_admin.config, connection=False, pid=False, env=()):
        url, process, proxy = self.live(make)
        if connection:
            self.assertIsNotNone(self.connect(proxy, self.echo()))
        if make is blocking:
            self.assertIsNone(self.connect(proxy, 443, host='blocked.test'))
        self.run_scenario(name, url, {**dict(env), **({'OURS_PID': str(process.pid)} if pid else {})})

    def test_dashboard(self):
        self.scenario('browser.mjs', connection=True)

    def test_diagram_editor(self):
        self.scenario('diagram-edit.mjs')

    def test_draft_offline(self):
        self.scenario('draft-offline.mjs', pid=True)

    def test_trial(self):
        self.scenario('trial.mjs', env={'CONFIG_FILE': str(self.temp / 'config.yaml'),
                                        'PASSWORD_HASH': password_hash()})

    def test_first_open(self):
        self.scenario('first-open.mjs')

    def test_config_errors(self):
        self.scenario('config-errors.mjs')

    def test_graph_zoom(self):
        self.scenario('graph-zoom.mjs')

    def test_graph_groups(self):
        self.scenario('graph-groups.mjs')

    def test_graph_theme(self):
        self.scenario('graph-theme.mjs')

    def test_phone(self):
        self.scenario('phone.mjs')

    def test_clients_and_adblock(self):
        self.scenario('tabs.mjs', env={'FREE_PORT': str(test_admin.port())})

    def test_keyboard(self):
        self.scenario('keyboard.mjs', connection=True)

    def test_connections(self):
        self.scenario('connections.mjs', make=long_names, connection=True)

    def test_texts(self):
        self.scenario('texts.mjs', make=blocking, connection=True)

    def test_basic_auth(self):
        self.scenario('basic-auth.mjs', make=with_users)

    def test_demo(self):
        self.run_scenario('demo-browser.mjs', self.demo('example.yaml'))

    def test_direction_drag(self):
        self.run_scenario('direction-drag.mjs', self.demo('example.yaml'))

    def test_diagram(self):
        self.run_scenario('diagram.mjs', self.demo('diagram.yaml'))


if __name__ == '__main__':
    unittest.main()
