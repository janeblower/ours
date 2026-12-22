"""The interop scripts refuse a sing-box older than the e2e image pins."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'interop'))

from pair import check_sing_box  # noqa: E402


class CheckSingBoxTest(unittest.TestCase):
    def binary(self, version):
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'sing-box'
        path.write_text(f'#!/bin/sh\necho "sing-box version {version}"\n')
        os.chmod(path, 0o755)
        return str(path)

    def test_older_than_pinned_is_refused(self):
        with self.assertRaises(SystemExit) as raised:
            check_sing_box(self.binary('1.13.13'))
        self.assertIn('1.13.13', str(raised.exception))

    def test_pinned_and_newer_pass(self):
        check_sing_box(self.binary('1.14.4'))
        check_sing_box(self.binary('1.15.0-alpha.13'))

    def test_unknown_version_is_refused(self):
        with self.assertRaises(SystemExit):
            check_sing_box(self.binary('dev'))


if __name__ == '__main__':
    unittest.main()
