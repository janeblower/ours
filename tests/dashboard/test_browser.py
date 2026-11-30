#!/usr/bin/env python3
"""Run dashboard browser checks with fresh loopback fixtures and a private Chromium profile."""
from contextlib import closing, nullcontext
import os
from pathlib import Path
import shutil
import subprocess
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
                },
                check=True, timeout=90,
            )

    def test_dashboard(self):
        self.run_scenario('browser.mjs', connection=True)

    def test_diagram_editor(self):
        self.run_scenario('diagram-edit.mjs')

    def test_draft_offline(self):
        self.run_scenario('draft-offline.mjs')


if __name__ == '__main__':
    unittest.main()
