#!/usr/bin/env python3
"""Run dashboard browser checks with fresh loopback fixtures and a private Chromium profile."""
from contextlib import closing, nullcontext
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest

import test_admin


class Browser(unittest.TestCase):
    def setUp(self):
        chromium = os.environ.get('CHROMIUM_BINARY') or next(
            (path for name in ('chromium', 'chromium-browser', 'google-chrome')
             if (path := shutil.which(name))), None
        )
        if not chromium:
            raise RuntimeError('Set CHROMIUM_BINARY to the path of a Chromium executable')
        profile = Path(self.enterContext(TemporaryDirectory(prefix='ours-chromium-')))
        log = self.enterContext((profile / 'chrome.log').open('w+'))
        chrome = subprocess.Popen(
            [chromium, '--headless', '--no-first-run', '--remote-debugging-port=0',
             f'--user-data-dir={profile}', 'about:blank'],
            stdout=log, stderr=log,
        )
        self.addCleanup(self.stop, chrome)
        for _ in range(200):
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

    def run_scenario(self, name, connection=False):
        test_admin.Dashboard.setUpClass()
        self.addCleanup(test_admin.Dashboard.tearDownClass)
        fixture = test_admin.Dashboard()
        url_file = Path(fixture.temp.name) / 'url'
        url_file.write_text(f'http://127.0.0.1:{fixture.admin}/#token={fixture.token}')
        with closing(fixture.socks()) if connection else nullcontext():
            subprocess.run(
                ['node', Path(__file__).with_name(name)],
                env={
                    **os.environ,
                    'CDP_URL': self.cdp,
                    'DASHBOARD_URL_FILE': str(url_file),
                    'OURS_PID': str(fixture.process.pid),
                    'FREE_PORT': str(test_admin.port()),
                },
                check=True, timeout=90,
            )

    def run_demo(self, name, config='example.yaml'):
        """`name` against demo.py on its own port, with `config`."""
        here = Path(__file__).parent
        directory = Path(self.enterContext(TemporaryDirectory(prefix='ours-demo-')))
        log = self.enterContext((directory / 'demo.log').open('w+'))
        demo = subprocess.Popen(
            [sys.executable, here / 'demo.py', '--config', here / config,
             '--port', str(test_admin.port())],
            stdout=log, stderr=log,
        )
        self.addCleanup(self.stop, demo)
        for _ in range(200):
            log.seek(0)
            if match := re.search(r'^DEMO .*: (http://\S+)$', log.read(), re.M):
                break
            if demo.poll() is not None:
                break
            time.sleep(.05)
        else:
            match = None
        if not match:
            log.seek(0)
            raise RuntimeError('demo.py did not start\n' + log.read())
        url_file = directory / 'url'
        url_file.write_text(match[1])
        subprocess.run(
            ['node', here / name],
            env={**os.environ, 'CDP_URL': self.cdp, 'DASHBOARD_URL_FILE': str(url_file)},
            check=True, timeout=90,
        )

    def test_dashboard(self):
        self.run_scenario('browser.mjs', connection=True)

    def test_diagram_editor(self):
        self.run_scenario('diagram-edit.mjs')

    def test_draft_offline(self):
        self.run_scenario('draft-offline.mjs')

    def test_graph_theme(self):
        self.run_scenario('graph-theme.mjs')

    def test_graph_groups(self):
        self.run_scenario('graph-groups.mjs')

    def test_graph_zoom(self):
        self.run_scenario('graph-zoom.mjs')

    def test_config_errors(self):
        self.run_scenario('config-errors.mjs')

    def test_phone(self):
        self.run_scenario('phone.mjs')

    def test_clients_and_adblock(self):
        self.run_scenario('tabs.mjs')

    def test_first_open(self):
        self.run_scenario('first-open.mjs')

    def test_demo(self):
        self.run_demo('demo-browser.mjs')

    def test_direction_drag(self):
        self.run_demo('direction-drag.mjs')

    def test_diagram(self):
        self.run_demo('diagram.mjs', 'diagram.yaml')


if __name__ == '__main__':
    unittest.main()
