"""Portable SDK suite. Run with unittest discovery against the installed wheel.

OpenDRP test code is under Elastic-2.0. See LICENSE in the same SDK release.
Third-party packages retain their own licenses.
"""

import json
import unittest
from datetime import date

import httpx
from opendrp_connector import ConnectorBase, __version__
from opendrp_connector.base import SDK_VERSION
from opendrp_connector.contract import (
    Permissions,
    PreflightError,
    fingerprint,
    preflight,
)


def candidate(**changes):
    manifest = {
        "schema": 1,
        "protocol": 2,
        "sdk": __version__,
        "package": "example",
        "version": "2.3.4",
        "function": "example.demo",
        "capabilities": ["lease", "heartbeat", "findings"],
        "access": "optional-external",
        "commercial": "free-commercial",
        "api": "v1",
        "plan": "demo",
        "terms": "https://example.invalid/terms",
        "reviewed": "2026-01-01",
        "expires": "2027-01-01",
        "basis": "test fixture",
        "registration": False,
        "key": False,
        "recipients": ["example.invalid"],
        "data": ["synthetic"],
        "rate": "one per day",
        "storage": "local",
        "display": "internal",
        "attribution": "required",
        "image_digest": "sha256:" + "a" * 64,
    }
    return manifest | changes


def check(manifest, platform="0.12.0", grants=None, approved=None):
    digest = fingerprint(manifest)
    preflight(
        manifest,
        platform=platform,
        approved_digest=approved or digest,
        permissions=grants or Permissions(consent=digest),
        today=date(2026, 12, 17),
    )


class ManifestPreflight(unittest.TestCase):
    def test_only_supported_tuple(self):
        self.assertEqual((__version__, SDK_VERSION), ("0.12.0", "0.12.0"))
        check(candidate())
        check(candidate(access="built-in"))
        for platform in ["0.10.0", "0.11.0", "0.11.1", "0.12.1"]:
            with self.subTest(platform=platform), self.assertRaises(PreflightError):
                check(candidate(), platform=platform)
        for change in [
            {"sdk": "0.10.0"},
            {"sdk": "0.11.1"},
            {"sdk": "0.11.2"},
            {"sdk": "0.12.1"},
            {"protocol": 2.0},
            {"protocol": 1},
            {"protocol": 3},
            {"schema": True},
            {"schema": 2},
            {"capabilities": ["heartbeat", "lease", "shell"]},
            {"commercial": "non-commercial"},
            {"commercial": "unverified"},
            {"expires": "2026-12-17"},
            {"command": "extra"},
            {"access": "BYOK"},
            {"access": "built-in", "registration": True},
            {"reviewed": "2027-01-01"},
        ]:
            with self.subTest(change=change), self.assertRaises(PreflightError):
                check(candidate(**change))

    def test_package_release_requires_new_approval(self):
        for package in ("hibp", "urlhaus", "openphish", "ransomware-live"):
            with self.subTest(package=package):
                current = candidate(package=package, version="0.2.0")
                check(current)
                for version in ("0.1.0", "0.1.1", "0.1.99"):
                    old = candidate(package=package, version=version)
                    with self.assertRaisesRegex(PreflightError, r"Packages in the 0\.1\.x line cannot run on this platform"):
                        check(old)
                    with self.assertRaisesRegex(PreflightError, "transfer"):
                        check(current, grants=Permissions(fingerprint(old)))
                for changes in ({"version": "0.2.1"}, {"image_digest": "sha256:" + "b" * 64}):
                    with self.assertRaisesRegex(PreflightError, "trusted"):
                        check(current | changes, approved=fingerprint(current))

    def test_upgrade_keeps_installed_release_on_failure(self):
        active = candidate()
        upgrade = candidate(version="2.3.5")
        with self.assertRaisesRegex(PreflightError, "trusted"):
            check(upgrade, approved=fingerprint(active))
            active = upgrade
        self.assertEqual(active["version"], "2.3.4")
        with self.assertRaisesRegex(PreflightError, "transfer"):
            check(upgrade, grants=Permissions(fingerprint(active)))

    def test_entitlement_is_independent(self):
        m = candidate(commercial="licensed", access="BYOK", key=True, registration=True)
        digest = fingerprint(m)
        for grants in [
            Permissions(digest, "", True, True),
            Permissions("", digest, True, True),
            Permissions(digest, digest, False, True),
            Permissions(digest, digest, True, False),
        ]:
            with self.assertRaises(PreflightError):
                check(m, grants=grants)
        check(m, grants=Permissions(digest, digest, True, True))


class Wire(unittest.IsolatedAsyncioTestCase):
    async def test_synthetic_job(self):
        worker = ConnectorBase(
            env={
                "CORE_URL": "https://example.invalid",
                "CONNECTOR_TOKEN": "fixture",
                "CONNECTOR_NAME": "fixture",
                "CONNECTOR_TYPE": "dns",
                "CONNECTOR_JOB_TYPE": "dns.fixture",
                "CONNECTOR_ASSET_TYPES": "domain",
                "CONNECTOR_FINDING_KIND": "dns",
            }
        )
        calls = []
        batches = []

        def handle(request):
            path = request.url.path.removeprefix("/api/v1/connectors/")
            calls.append(path)
            body = json.loads(request.content or b"{}")
            job = {"job_id": "sample", "lease_token": "lease"}
            if path == "register":
                self.assertEqual(body["info"]["version"], SDK_VERSION)
                self.assertEqual(
                    (body["api_version"], body["protocol_version"]), (__version__, 2)
                )
            elif path == "me/work":
                return httpx.Response(200, json=job)
            elif path == "me/heartbeat":
                self.assertEqual(body, job if "me/work" in calls else {})
            elif path == "me/findings/sample":
                self.assertEqual(request.headers["X-Connector-Lease"], "lease")
                batches.append((request.headers["X-Connector-Batch-Index"], body))
                if len(batches) == 1:
                    return httpx.Response(503, headers={"Retry-After": "0"})
                return httpx.Response(200, json={"accepted": 1})
            elif path == "me/complete/sample":
                self.assertTrue(body["ok"])
                self.assertEqual(body["lease_token"], "lease")
            else:
                self.fail(path)
            return httpx.Response(200, json={})

        async with httpx.AsyncClient(
            base_url=worker.core_url, transport=httpx.MockTransport(handle)
        ) as client:
            worker._client = client
            await worker.register()
            await worker.heartbeat()
            job = await worker.poll_work()
            await worker.heartbeat()
            await worker.submit_findings(job["job_id"], [{"synthetic": True}])
            await worker.complete(job["job_id"], {"accepted": 1})
        self.assertEqual(len(batches), 2)
        self.assertEqual(*batches)
        self.assertEqual(calls[-1], "me/complete/sample")
