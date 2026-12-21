"""Test the parity gate and the launcher of the two build files."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MISSING = 'lantern-tool-that-does-not-exist'


class MakeParityTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.dir = Path(self.temporary.name)
        (self.dir / 'scripts').mkdir()
        for name in ('Makefile', 'ZMakefile', 'scripts/mk.sh'):
            shutil.copy(ROOT / name, self.dir / name)

    def parity(self, **env):
        return subprocess.run([str(ROOT / 'scripts/check-make-parity.sh'), str(self.dir)],
                              env=dict(os.environ, **{'ZMAKE_CMD': MISSING, **env}),
                              capture_output=True, text=True, check=False)

    def change(self, name, old, new):
        path = self.dir / name
        text = path.read_text()
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1))

    def test_same_files_pass_without_zmake(self):
        result = self.parity()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('NOTE', result.stdout)

    def test_strict_mode_needs_zmake(self):
        self.assertNotEqual(self.parity(PARITY_STRICT='1').returncode, 0)

    def test_each_difference_fails(self):
        for name, old, new in (
            ('Makefile', 'BIN_DIR := bin', 'BIN_DIR := out'),
            ('ZMakefile', '$(GO) vet ./...', '$(GO) vet ./server'),
            ('ZMakefile', '@check: build vet', '@check: vet build'),
            ('Makefile', '## vet: run go vet', '## vet: run vet'),
            ('ZMakefile', '@clean:', '@tidy:'),
        ):
            with self.subTest(change=new):
                original = (self.dir / name).read_text()
                self.change(name, old, new)
                self.assertNotEqual(self.parity().returncode, 0)
                (self.dir / name).write_text(original)

    def test_launcher_prefers_zmake_and_falls_back_to_make(self):
        for tool in ('zmake-stub', 'make-stub'):
            stub = self.dir / tool
            stub.write_text('#!/bin/sh\necho "${0##*/} $*"\n')
            stub.chmod(0o755)
        env = dict(os.environ, MAKE_CMD=str(self.dir / 'make-stub'))
        launcher = str(self.dir / 'scripts/mk.sh')
        for zmake, want in ((str(self.dir / 'zmake-stub'), 'zmake-stub -f ZMakefile check'),
                            (MISSING, 'make-stub -f Makefile check')):
            result = subprocess.run([launcher, 'check'], env=dict(env, ZMAKE=zmake),
                                    capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout.strip(), want)


if __name__ == '__main__':
    unittest.main()
