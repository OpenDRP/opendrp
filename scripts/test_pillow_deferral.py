"""Offline regression tests for the temporary Pillow audit deferral."""

import io
import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import check_pillow_deferral as policy


class PillowDeferralTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(policy, "BACKEND", root))
        self.lock = root / "requirements.txt"
        self.lock.write_text("pillow==13.0.0 \\\n")
        self.app = root / "app/__init__.py"
        self.app.parent.mkdir()
        self.app.write_text('__version__ = "0.12.2"\n')
        self.issue = dict(id=policy.CVE, aliases=[policy.GHSA], fix_versions=[])
        self.dep = dict(name="pillow", version="13.0.0", vulns=[self.issue])
        self.raw = dict(dependencies=[self.dep])
        self.data = dict(
            info=dict(name="Pillow", version="13.0.0"),
            releases={"13.0.0": [{}]},
            vulnerabilities=[dict(id=policy.GHSA, aliases=[policy.CVE], fixed_in=[], withdrawn=None)],
        )
        self.request = self.enterContext(patch.object(policy, "urlopen"))
        self.request.side_effect = lambda *a, **kw: io.StringIO(json.dumps(self.data))
        self.clock = self.enterContext(patch.object(policy, "datetime"))
        self.clock.now.return_value = policy.DEADLINE - timedelta(microseconds=1)

    def test_scope_and_deadline(self):
        clean = dict(dependencies=[dict(self.dep, vulns=[])])
        self.assertTrue(policy.eligible(self.lock, self.raw))
        self.assertTrue(policy.eligible(self.lock, self.raw, clean))
        self.assertFalse(policy.eligible(self.lock, self.raw, dict(dependencies=[])))
        self.assertFalse(policy.eligible(self.lock.with_name("requirements-build.txt"), self.raw))
        self.clock.now.return_value = policy.DEADLINE
        self.assertFalse(policy.eligible(self.lock, self.raw))

    def test_changed_inputs(self):
        for path, replacement in [
            (self.app, '__version__ = "0.12.1"'),
            (self.app, '__version__ = "0.12.3"'),
            (self.lock, self.lock.read_text() * 2),
            (self.lock, "pillow==13.1.0"),
        ]:
            with self.subTest(path=path, replacement=replacement):
                original = path.read_text()
                path.write_text(replacement)
                self.assertFalse(policy.eligible(self.lock, self.raw))
                path.write_text(original)

    def test_changed_evidence(self):
        for obj, change in [
            (self.dep, dict(name="other")),
            (self.dep, dict(version="13.0.1")),
            (self.issue, dict(id="other")),
            (self.issue, dict(aliases=["other"])),
            (self.dep, dict(skip_reason="incomplete")),
            (self.issue, dict(fix_versions=["13.1.0"])),
            (self.dep, dict(vulns=[self.issue, self.issue])),
            (self.raw, dict(dependencies=[self.dep, dict(name="other", vulns=[self.issue])])),
            (self.raw, dict(dependencies=[])),
            (self.data["info"], dict(version="13.1.0")),
            (self.data["releases"], {"13.1.0": [{}]}),
            (self.data, dict(vulnerabilities=[])),
        ]:
            with self.subTest(change=change), patch.dict(obj, change):
                self.assertFalse(policy.eligible(self.lock, self.raw))

    def test_recheck_before_accepting_filtered_report(self):
        clean = dict(dependencies=[dict(self.dep, vulns=[])])
        self.assertTrue(policy.eligible(self.lock, self.raw))
        self.data["releases"]["13.1.0"] = [{}]
        self.assertFalse(policy.eligible(self.lock, self.raw, clean))

    def test_deadline_during_request(self):
        self.clock.now.side_effect = [policy.DEADLINE - timedelta(seconds=1), policy.DEADLINE]
        self.assertFalse(policy.eligible(self.lock, self.raw))

    def test_network_error(self):
        self.request.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            policy.eligible(self.lock, self.raw)


if __name__ == "__main__":
    unittest.main()
