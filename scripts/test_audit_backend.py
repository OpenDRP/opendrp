"""Offline checks for the backend audit gate."""

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import audit_backend as gate


class AuditTest(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(gate, "BACKEND", folder))
        self.lock = folder / gate.LOCKS[0]
        self.lock.write_text("demo_lib==1.0 \\\n    --hash=sha256:abc\n")
        (folder / gate.LOCKS[1]).write_text("-r requirements.txt\ntool==2\n")
        (folder / gate.LOCKS[2]).write_text("tool==2\n")
        self.demo = {"name": "demo-lib", "version": "1.0", "vulns": []}
        self.tool = {"name": "tool", "version": "2", "vulns": []}

    def test_exact_coverage(self):
        for deps in ([], [self.demo, self.demo], [self.tool], [None],
                     [self.demo | {"version": "0"}], [self.demo | {"vulns": [{"id": "example"}]}],
                     [self.demo | {"skip_reason": "unavailable"}], [{"name": "demo-lib", "version": "1.0"}]):
            with self.subTest(deps=deps), self.assertRaises(ValueError):
                gate.verify(self.lock, json.dumps({"dependencies": deps}))
        for raw in ("", "not JSON", "{}", "null", '{"dependencies":{}}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                gate.verify(self.lock, raw)

    def test_every_lock_runs_and_failures_are_visible(self):
        for failure in ("none", "missing", "empty", "exit", "finding", "resolution"):
            def audit(args, check):
                if args[0] != "pip-audit":
                    self.assertIn("--dry-run", args)
                    self.assertIn("--ignore-installed", args)
                    self.assertIn("--require-hashes", args)
                    return subprocess.CompletedProcess(args, 2 if failure == "resolution" else 0)
                self.assertIn("--strict", args)
                name = Path(args[args.index("--requirement") + 1]).name
                self.assertIn("--require-hashes", args)
                self.assertIn("--disable-pip", args)
                if name == "requirements-dev.txt":
                    self.assertEqual(Path(args[args.index("-r") + 1]), self.lock)
                path = Path(args[args.index("--output") + 1])
                deps = [[self.demo], [self.demo, self.tool], [self.tool]][gate.LOCKS.index(name)]
                issue = failure if name == self.lock.name else "none"
                if issue == "finding":
                    deps = [self.demo | {"vulns": [{"id": "example"}]}]
                if issue != "missing":
                    path.write_text("" if issue == "empty" else json.dumps({"dependencies": deps}))
                return subprocess.CompletedProcess(args, 1 if issue == "exit" else 0)

            out, err = io.StringIO(), io.StringIO()
            with self.subTest(failure=failure), patch.object(subprocess, "run", audit), \
                    redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(gate.main(), int(failure != "none"))
                for name in gate.LOCKS:
                    self.assertIn(f"Auditing backend/{name}", out.getvalue())
                self.assertEqual(bool(err.getvalue()), failure != "none")
                if failure == "finding":
                    self.assertIn("example", out.getvalue())


if __name__ == "__main__":
    unittest.main()
