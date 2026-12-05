#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Exercise the blocked-stderr controls' staged source copy through --self-test."""

import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[1]
CONTROLS = Path(__file__).with_name('blocked-stderr-controls.sh')
BASH = shutil.which('bash', path=os.environ.get('PATH', os.defpath))
if BASH is not None:
    BASH = os.path.abspath(BASH)


@unittest.skipUnless(os.name == 'posix' and BASH is not None, 'requires Bash')
class BlockedStderrCopyTests(unittest.TestCase):
    def test_staged_workspace_loads_with_xtask_member(self):
        with TemporaryDirectory(dir='/tmp') as scratch:
            out = Path(scratch) / 'staged-control'
            result = subprocess.run([BASH, CONTROLS, '--self-test', out],
                                    cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('STDERR-CONTROL-COPY: workspace metadata includes xtask',
                          result.stdout)
            self.assertIn('STDERR-CONTROL-COPY: missing xtask member, wrong name, and wrong root are refused',
                          result.stdout)


if __name__ == '__main__':
    unittest.main()
