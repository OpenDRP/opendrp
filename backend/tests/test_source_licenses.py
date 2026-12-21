"""Exercise the source notice gate in disposable source trees without Git."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = Path("licenses/third-party.json")
NOTICES = Path("THIRD_PARTY_NOTICES.md")


@unittest.skipUnless((ROOT / "CODE_OF_CONDUCT.md").is_file(), "requires the full source tree")
class SourceNotices(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.data = json.loads((ROOT / REGISTRY).read_bytes())
        self.entries = {item["id"]: item for item in self.data["components"]}
        paths = {REGISTRY, NOTICES, Path("scripts/check_licenses.py")}
        for item in self.entries.values():
            paths.update(map(Path, item["paths"]))
            paths.add(Path(item["text"]))
        for path in paths:
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, self.root / path)

    def check(self, *args, error=None):
        result = subprocess.run(
            [sys.executable, "-I", "-B", "scripts/check_licenses.py", "--source", *args],
            cwd=self.root, capture_output=True,
        )
        if error is None:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(error, result.stderr.decode("utf-8"))
            self.assertNotIn(b"Traceback", result.stderr)
        return result.stdout

    def save(self):
        (self.root / REGISTRY).write_text(json.dumps(self.data), encoding="utf-8")

    def test_archive_and_rendering(self):
        expected = (self.root / NOTICES).read_bytes()
        for _ in range(2):
            (self.root / NOTICES).unlink()
            self.check("--write")
            self.assertEqual(expected, (self.root / NOTICES).read_bytes())
        self.check()
        self.assertEqual(expected, self.check("--render", "source"))
        for item in self.entries.values():
            self.assertIn((self.root / item["text"]).read_bytes(), expected)
        for target in ("frontend", "backend"):
            output = self.check("--render", target)
            for item in self.entries.values():
                body = (self.root / item["text"]).read_bytes()
                self.assertEqual(body in output, target in item["targets"], item["id"])

    def test_each_component_required(self):
        for item in self.entries.values():
            with self.subTest(component=item["id"]):
                self.data["components"] = [v for v in self.entries.values() if v != item]
                self.save()
                self.check("--write", error=item["id"])

    def test_invalid_registry(self):
        item = self.entries["shadcn-ui"]
        for field, value in (
            ("paths", item["paths"][:-1]),
            ("paths", item["paths"] + ["frontend/unknown.tsx"]),
            ("paths", ["../outside.tsx"]),
            ("text", "licenses/texts/../third-party.json"),
            ("text", "C:/outside.txt"),
            ("sha256", "0" * 64),
            ("source", "https://example.org/wrong"),
            ("license_url", "http://example.org/LICENSE"),
            ("revision", "main"),
            ("targets", ["source"]),
            ("holder", ""),
            ("license", "Apache-2.0"),
        ):
            with self.subTest(field=field, value=value):
                saved = item[field]
                item[field] = value
                self.save()
                self.check("--write", error=item["id"])
                item[field] = saved
        self.data["components"].append(item)
        self.save()
        self.check(error=item["id"])

    def test_empty_and_modified_text(self):
        item = self.entries["heroicons"]
        path = self.root / item["text"]
        original = path.read_bytes()
        for value in (b"", b"  \n", original + b" "):
            path.write_bytes(value)
            self.check("--write", error=item["id"])

    def test_missing_file(self):
        item = self.entries["alembic-template"]
        (self.root / item["paths"][0]).unlink()
        self.check(error=item["id"])

    def test_text_cannot_escape_through_link(self):
        # Replacing the whole directory invalidates the very first entry.
        item = self.data["components"][0]
        path = self.root / item["text"]
        if os.name == "nt":
            # Directory junctions exercise resolution without SeCreateSymbolicLinkPrivilege.
            import _winapi

            other = self.root / "outside"
            path.parent.rename(other)
            try:
                _winapi.CreateJunction(str(other), str(path.parent))
            except PermissionError:
                self.skipTest("this sandbox blocks directory junctions")
            self.addCleanup(path.parent.rmdir)
        else:
            other = self.root / "outside.txt"
            path.rename(other)
            path.symlink_to(other)
        self.check("--write", error=item["id"])

    def test_stale_notice_and_covenant_credit(self):
        (self.root / NOTICES).write_bytes(b"stale\n")
        self.check(error=NOTICES.name)
        self.check("--write")
        path = self.root / "CODE_OF_CONDUCT.md"
        path.write_bytes(path.read_bytes().replace(b"creativecommons.org", b"example.org"))
        self.check("--write", error="contributor-covenant")


if __name__ == "__main__":
    unittest.main()
