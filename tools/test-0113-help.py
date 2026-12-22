#!/usr/bin/env python3
"""Exercise the unpacked installer help without running any installation stage."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = "install-0.12.113.sh"
ENTRY = "tools/0113-install.py"


def snapshot(root):
    return {p.relative_to(root): hashlib.sha256(p.read_bytes()).digest() if p.is_file() else None
            for p in root.rglob("*")}


class HelpTest(unittest.TestCase):
    def check_help(self, interpreter, entry):
        with tempfile.TemporaryDirectory() as work:
            kit = Path(work) / "PAUK seller kit"
            (kit / "tools").mkdir(parents=True)
            for name in (SCRIPT, ENTRY, "tools/0113-update.py"):
                shutil.copyfile(ROOT / name, kit / name)
            before = snapshot(kit)
            env = os.environ.copy()
            for var in ("PYTHONDONTWRITEBYTECODE", "PYTHONPYCACHEPREFIX", "PYTHONPATH", "PYTHONHOME"):
                env.pop(var, None)
            help_text = None
            for flag in ("--help", "-h"):
                with self.subTest(flag=flag):
                    proc = subprocess.run([interpreter, str(kit / entry), flag], cwd=work,
                                          env=env, stdin=subprocess.DEVNULL,
                                          capture_output=True, timeout=15)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertIn(b"Usage: sudo bash install-0.12.113.sh", proc.stdout)
                    self.assertIn(b"--recover", proc.stdout)
                    if help_text is None:
                        help_text = proc.stdout
                    self.assertEqual(proc.stdout, help_text)
                    self.assertEqual(snapshot(kit), before)

    def test_python_help(self):
        self.check_help(sys.executable, ENTRY)

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires POSIX Bash")
    def test_bash_help(self):
        self.check_help("bash", SCRIPT)


if __name__ == "__main__":
    unittest.main()
