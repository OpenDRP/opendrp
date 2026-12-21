"""Exercise the licence check against disposable files, including packaged copies."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class LicenceText(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.gate = self.root / "scripts/check_elv2.py"
        self.gate.parent.mkdir()
        shutil.copyfile(ROOT / "scripts/check_elv2.py", self.gate)
        self.licence = self.root / "LICENSE"
        self.original = (ROOT / "LICENSE").read_bytes()
        self.licence.write_bytes(self.original)

    def check(self, *copies, error=None):
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(self.gate), *copies],
            cwd=self.root, capture_output=True,
        )
        if error is None:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b"Elastic-2.0", result.stdout)
        else:
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(error, result.stderr)
            self.assertNotIn(b"Traceback", result.stderr)

    def test_full_text_and_copy(self):
        (self.root / "copy.txt").write_bytes(self.original)
        self.check()
        self.check("copy.txt")

    def test_lost_paragraph_addition_and_line_endings(self):
        paragraphs = self.original.split(b"\n\n")
        paragraphs.pop(next(i for i, p in enumerate(paragraphs) if p.startswith(b"You may not provide")))
        for value in (
            b"\n\n".join(paragraphs),
            self.original + b"Unreviewed addition\n",
            self.original.replace(b"\n", b"\r\n"),
        ):
            with self.subTest(size=len(value)):
                self.licence.write_bytes(value)
                self.check(error=b"LICENSE")

    def test_missing_and_mismatched_copies(self):
        self.check("missing.txt", error=b"missing.txt")
        (self.root / "first.txt").write_bytes(self.original)
        (self.root / "second.txt").write_bytes(self.original[:-1])
        self.check("first.txt", "second.txt", error=b"second.txt")


if __name__ == "__main__":
    unittest.main()
