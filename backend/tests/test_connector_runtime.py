"""Unit tests for first-party connector runtime behavior.

The core connector protocol is covered separately. These tests exercise the
code that runs inside connector containers without contacting real providers,
DNS servers, subprocesses, or target hosts.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import socket
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest


_ROOT = Path(__file__).resolve().parents[2]
_CONNECTORS = _ROOT / "connectors"
_BASE = _CONNECTORS / "base"
if str(_BASE) not in sys.path:
    sys.path.insert(0, str(_BASE))


def _load_module(module_name: str, path: Path):
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


_dnsmodule = _load_module("opendrp_test_dnstwist", _CONNECTORS / "dnstwist" / "main.py")

DNSTwistConnector = _dnsmodule.DNSTwistConnector


@pytest.fixture()
def connector_env(monkeypatch: pytest.MonkeyPatch):
    values = {
        "CORE_URL": "http://core:8000",
        "CONNECTOR_TOKEN": "test-token",
        "CONNECTOR_NAME": "test-connector",
        "CONNECTOR_TYPE": "phishing",
        "CONNECTOR_JOB_TYPE": "phishing.test-connector",
        "POLL_INTERVAL_SEC": "0.01",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    return values


class TestDnstwistConnector:
    @pytest.mark.asyncio
    async def test_startup_readiness_says_no_provider_key_is_needed(self, connector_env):
        """A compute-only worker declares that fact instead of looking key-less."""
        connector = DNSTwistConnector()
        connector._request = AsyncMock(return_value=httpx.Response(200, json={}))

        await connector.register()

        assert connector._request.await_args_list[0].args[:2] == (
            "POST",
            "/api/v1/connectors/register",
        )
        readiness = connector._request.await_args_list[-1]
        assert readiness.args[:2] == ("POST", "/api/v1/connectors/me/readiness")
        body = readiness.kwargs["json"]
        assert body["credentials_configured"] is False
        assert body["credential_state"] == "unknown"
        assert body["capabilities"] == ["domain"]
        # Nothing it does is billed to a metered provider account.
        assert body["operations"] == []

    @pytest.mark.asyncio
    async def test_empty_scan_does_not_spawn_process(self, connector_env, monkeypatch):
        connector = DNSTwistConnector()
        connector._request = AsyncMock(return_value=httpx.Response(200, json={}))
        spawn = AsyncMock()
        monkeypatch.setattr(_dnsmodule.asyncio, "create_subprocess_exec", spawn)
        findings, summary = await connector.run_scan({"job_id": "job-1", "params": {}})
        assert findings == []
        assert summary["domains_scanned"] == 0
        spawn.assert_not_awaited()
        # Even a scan with nothing to do republishes the row, so an operator sees
        # the worker alive without waiting for real work.
        assert connector._request.await_args_list[-1].args[1] == "/api/v1/connectors/me/readiness"

    @pytest.mark.asyncio
    async def test_fuzzer_classes_bring_their_companion_file_or_are_reported(
        self, connector_env, monkeypatch, tmp_path
    ):
        """W4.1/W4.2: the class decides the fuzzer *and* the dictionary it needs.

        The CLI refuses ``--tld``/``--dictionary`` unless the matching fuzzer is in the
        same ``--fuzzers`` list, which is exactly the coupling a raw fuzzer list cannot
        express: the old knob could build an invocation the binary rejects. A class
        whose dictionary is missing is left out by name instead of taking the domain
        down with it.
        """
        connector = DNSTwistConnector()
        connector.fuzzer_classes = ["typo", "tld"]
        captured: list[list[str]] = []

        class FakeProcess:
            returncode = 0

            async def communicate(self):
                return b"[]", b""

        async def fake_spawn(*args, **kwargs):
            captured.append(list(args))
            return FakeProcess()

        monkeypatch.setattr(_dnsmodule.asyncio, "create_subprocess_exec", fake_spawn)
        monkeypatch.setattr(_dnsmodule, "_PACKAGED_TLD_DICTIONARIES", ())
        connector.tld_dictionary = "/nonexistent/tld.dict"
        await connector.run_domain("example.com", "job-1")
        missing = captured[-1]
        assert "--tld" not in missing
        assert "tld-swap" not in missing[missing.index("--fuzzers") + 1]

        dictionary = tmp_path / "tld.dict"
        dictionary.write_text("com\nnet\n", encoding="utf-8")
        connector.tld_dictionary = str(dictionary)
        await connector.run_domain("example.com", "job-1")
        present = captured[-1]
        assert present[present.index("--tld") + 1] == str(dictionary)
        assert "tld-swap" in present[present.index("--fuzzers") + 1]

    @pytest.mark.asyncio
    async def test_the_candidate_cap_is_reported_and_nothing_is_resolved_past_it(
        self, connector_env, monkeypatch
    ):
        """W4.1: the limit is on candidates, and it is where it costs nothing.

        The CLI has no candidate option — it generates what the fuzzers generate — so a
        permutation that never gets resolved and never gets submitted spends no DNS
        request. How many were dropped is reported, because a silent cap and a domain
        with fewer look-alikes look the same in every other counter.
        """
        connector = DNSTwistConnector()
        connector.max_candidates = 2
        built: list[int] = []

        class TrackingResolver:
            def __init__(self, **kwargs):
                built.append(1)

            async def query(self, *args, **kwargs):
                return []

        payload = [
            {"domain": f"hit{n}.example", "fuzzer": "addition", "dns_a": ["198.51.100.4"]}
            for n in range(4)
        ]

        class FakeProcess:
            returncode = 0

            async def communicate(self):
                return json.dumps(payload).encode(), b""

        async def fake_spawn(*args, **kwargs):
            return FakeProcess()

        monkeypatch.setattr(_dnsmodule.asyncio, "create_subprocess_exec", fake_spawn)
        monkeypatch.setattr(_dnsmodule.aiodns, "DNSResolver", TrackingResolver)
        connector.submit_findings = AsyncMock(return_value={"accepted": 1})

        outcome = await connector.run_domain("example.com", "job-1")
        assert outcome.tally["candidates"] == 2
        assert outcome.truncated is True
        # Every candidate carried its own address, so no resolver was needed at all.
        assert built == []

    @pytest.mark.asyncio
    async def test_a_domain_with_nothing_to_resolve_builds_no_resolver(
        self, connector_env, monkeypatch
    ):
        """W4.4, as the regression it was: a domain with no permutations must not need
        a DNS client at all.

        The resolver used to be constructed before the candidate loop, so on a host
        where ``aiodns`` cannot start (Windows without a Selector event loop) a scan
        whose permutations are simply not registered failed outright instead of
        reporting zero.
        """
        connector = DNSTwistConnector()
        built: list[int] = []

        class ExplodingResolver:
            def __init__(self, **kwargs):
                built.append(1)
                raise RuntimeError("aiodns needs a SelectorEventLoop on Windows")

        class FakeProcess:
            returncode = 0

            async def communicate(self):
                return json.dumps(
                    [{"domain": "unregistered.example", "fuzzer": "addition"}]
                ).encode(), b""

        async def fake_spawn(*args, **kwargs):
            return FakeProcess()

        monkeypatch.setattr(_dnsmodule.asyncio, "create_subprocess_exec", fake_spawn)
        monkeypatch.setattr(_dnsmodule.aiodns, "DNSResolver", ExplodingResolver)

        outcome = await connector.run_domain("example.com", "job-1")
        assert outcome.tally == {"candidates": 1, "resolved": 0, "stored": 0}
        assert outcome.error is False
        assert built == [1]

    @pytest.mark.asyncio
    async def test_the_event_loop_resolver_replaces_aiodns_on_a_host_it_cannot_run_on(
        self, connector_env, monkeypatch
    ):
        """W4.4: the fallback resolves through the loop and keeps the same safety rule."""
        connector = DNSTwistConnector()

        class ExplodingResolver:
            def __init__(self, **kwargs):
                raise RuntimeError("aiodns needs a SelectorEventLoop on Windows")

        class FakeLoop:
            async def getaddrinfo(self, name, port, **kwargs):
                # A public address and one that must never be stored: the fallback has
                # to be the same decision, not a weaker one.
                return [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.7", 0)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
                ]

        monkeypatch.setattr(_dnsmodule.aiodns, "DNSResolver", ExplodingResolver)
        monkeypatch.setattr(_dnsmodule.asyncio, "get_running_loop", lambda: FakeLoop())
        assert await connector._resolve_addresses("look-alike.example") == ["198.51.100.7"]

    @pytest.mark.asyncio
    async def test_mail_facts_report_mail_that_has_no_spf_policy(
        self, connector_env, monkeypatch
    ):
        """W4.3: `mx_without_spf` is answered, not inferred.

        The rule reads "accepts mail and publishes no SPF record", so the mail servers
        come from the CLI's MX check and the policy from one free TXT question. A TXT
        lookup that failed reports neither — silence is not "publishes no SPF".
        """
        connector = DNSTwistConnector()
        connector.mx_check = True
        answers: list = []

        class FakeResolver:
            def __init__(self, **kwargs):
                pass

            async def query(self, name, record_type):
                assert record_type == "TXT"
                return answers

        monkeypatch.setattr(_dnsmodule.aiodns, "DNSResolver", FakeResolver)
        facts = await connector._mail_facts("look-alike.example", {"dns_mx": ["mx1.example"], "mx_spy": True})
        assert facts == {
            "mx_hosts": ["mx1.example"],
            "mx_spy": True,
            "mx_without_spf": True,
            "capability": "mx",
        }

        answers.append(SimpleNamespace(text="v=spf1 -all"))
        published = await connector._mail_facts("look-alike.example", {"dns_mx": ["mx1.example"]})
        assert "mx_without_spf" not in published

        # No MX records: there is nothing for the SPF half to mean.
        assert await connector._mail_facts("look-alike.example", {}) == {}

    @pytest.mark.asyncio
    async def test_content_inspection_runs_only_where_the_module_can(
        self, connector_env, monkeypatch
    ):
        """W4.3: a capability the image cannot run is a named skip, not a quiet zero.

        ``--phash`` and screenshots are deliberately not used: they render pages with a
        headless browser, which this connector does not do.
        """
        connector = DNSTwistConnector()
        connector.content_inspection = True
        captured: list[list[str]] = []

        class FakeProcess:
            returncode = 0

            async def communicate(self):
                return b"[]", b""

        async def fake_spawn(*args, **kwargs):
            captured.append(list(args))
            return FakeProcess()

        monkeypatch.setattr(_dnsmodule.asyncio, "create_subprocess_exec", fake_spawn)
        monkeypatch.setattr(_dnsmodule, "_tlsh_available", lambda: False)
        outcome = await connector.run_domain("example.com", "job-1")
        assert "--lsh" not in captured[-1]
        assert outcome.skips == ["content_inspection_unavailable"]

        monkeypatch.setattr(_dnsmodule, "_tlsh_available", lambda: True)
        await connector.run_domain("example.com", "job-1")
        assert captured[-1][captured[-1].index("--lsh") + 1] == "tlsh"
        assert "--phash" not in captured[-1]

    @pytest.mark.asyncio
    async def test_command_uses_bounded_defaults_and_system_dns(self, connector_env, monkeypatch):
        connector = DNSTwistConnector()
        captured = {}

        class FakeProcess:
            returncode = 0

            async def communicate(self):
                return b"[]", b""

        async def fake_spawn(*args, **kwargs):
            captured["args"] = args
            return FakeProcess()

        monkeypatch.setattr(_dnsmodule.asyncio, "create_subprocess_exec", fake_spawn)
        await connector.run_domain("example.com", "job-1")
        command = list(captured["args"])
        assert "--fuzzers" in command
        assert "homoglyph" not in command[command.index("--fuzzers") + 1]
        assert "--tld" not in command
        assert "--nameservers" not in command
        assert command[command.index("--threads") + 1] == "8"

    def test_an_unusable_numeric_setting_falls_back_instead_of_killing_the_worker(
        self, connector_env, monkeypatch
    ):
        """A typo in a documented setting is a misconfiguration, not a broken worker.

        ``DNSTWIST_TIMEOUT_SECONDS`` was read with a bare ``float()`` at import, so
        ``abc`` killed the process before it could register, and a negative value
        was accepted and made every scan time out instantly. The other two numeric
        settings raised in the constructor for the same reason. Every other worker
        bounds a setting and falls back to the default when it cannot use it.
        """
        monkeypatch.setenv("DNSTWIST_TIMEOUT_SECONDS", "abc")
        monkeypatch.setenv("DNSTWIST_THREADS", "-5")
        monkeypatch.setenv("DNSTWIST_MAX_CANDIDATES", "many")
        module = _load_module(
            "opendrp_test_dnstwist_env", _CONNECTORS / "dnstwist" / "main.py"
        )
        assert module._DNSTWIST_SUBPROCESS_TIMEOUT == 120.0
        connector = module.DNSTwistConnector()
        assert connector.threads == 8
        assert connector.max_candidates == module._DEFAULT_MAX_CANDIDATES

        # A value inside the documented range is still the operator's.
        monkeypatch.setenv("DNSTWIST_TIMEOUT_SECONDS", "45")
        assert (
            _load_module(
                "opendrp_test_dnstwist_env_ok", _CONNECTORS / "dnstwist" / "main.py"
            )._DNSTWIST_SUBPROCESS_TIMEOUT
            == 45.0
        )

    @pytest.mark.asyncio
    async def test_run_domain_filters_original_and_unresolved_entries(
        self, connector_env, monkeypatch
    ):
        connector = DNSTwistConnector()
        payload = [
            {"domain": "example.com", "fuzzer": "*original", "dns_a": ["192.0.2.1"]},
            {"domain": "evil.example", "fuzzer": "homoglyph", "dns_a": ["!invalid"]},
            {
                "domain": "phish.example",
                "fuzzer": "addition",
                "dns_a": ["198.51.100.4"],
            },
        ]

        class FakeProcess:
            returncode = 0

            async def communicate(self):
                return json.dumps(payload).encode(), b""

        async def fake_spawn(*args, **kwargs):
            assert args[0] == "dnstwist"
            assert args[-1] == "example.com"
            return FakeProcess()

        class FakeResolver:
            def __init__(self, **kwargs):
                pass

            async def query(self, *args, **kwargs):
                return []

        class FakeWriter:
            def close(self):
                return None

            async def wait_closed(self):
                return None

        monkeypatch.setattr(_dnsmodule.asyncio, "create_subprocess_exec", fake_spawn)
        monkeypatch.setattr(_dnsmodule.aiodns, "DNSResolver", FakeResolver)
        monkeypatch.setattr(
            _dnsmodule.asyncio,
            "open_connection",
            AsyncMock(return_value=(SimpleNamespace(), FakeWriter())),
        )
        connector.submit_findings = AsyncMock(return_value={"accepted": 1})

        outcome = await connector.run_domain("example.com", "job-1")
        # Two permutations survived the original-domain filter, one resolved to
        # a public address, and the core stored it.
        assert outcome.tally == {"candidates": 2, "resolved": 1, "stored": 1}
        connector.submit_findings.assert_awaited_once()
        finding = connector.submit_findings.await_args.args[1][0]
        assert finding["phishing_domain"] == "phish.example"
        assert finding["original_domain"] == "example.com"

    @pytest.mark.asyncio
    async def test_run_domain_timeout_kills_process(self, connector_env, monkeypatch):
        connector = DNSTwistConnector()
        killed = {"value": False}

        class HangingProcess:
            returncode = 0

            async def communicate(self):
                raise asyncio.TimeoutError

            def kill(self):
                killed["value"] = True

        async def fake_spawn(*args, **kwargs):
            return HangingProcess()

        monkeypatch.setattr(_dnsmodule.asyncio, "create_subprocess_exec", fake_spawn)
        monkeypatch.setattr(_dnsmodule, "_DNSTWIST_SUBPROCESS_TIMEOUT", 0.001)
        outcome = await connector.run_domain("example.com", "job-1")
        assert outcome.tally == {"candidates": 0, "resolved": 0, "stored": 0}
        assert outcome.error is True
        assert killed["value"] is True

    @pytest.mark.asyncio
    async def test_one_domain_error_does_not_touch_another_domains_counters(
        self, connector_env, monkeypatch
    ):
        """The outcome of a domain is its own, not a flag on the worker.

        The error used to be stored on the connector and read after the call, so
        the result of a scan depended on the order in which the instance mutated
        itself. A failing domain must leave the tally and the flags of the next
        one exactly as they would have been alone.
        """
        connector = DNSTwistConnector()
        connector._request = AsyncMock(return_value=httpx.Response(200, json={}))

        async def fake_run_domain(domain: str, job_id: str):
            if domain == "broken.example":
                return _dnsmodule.DomainScan(tally=connector._empty_tally(), error=True)
            tally = connector._empty_tally()
            tally.update({"candidates": 3, "resolved": 2, "stored": 1})
            return _dnsmodule.DomainScan(tally=tally)

        monkeypatch.setattr(connector, "run_domain", fake_run_domain)

        _findings, summary = await connector.run_scan(
            {
                "job_id": "job-1",
                "params": {"domains": ["broken.example", "ok.example"]},
            }
        )

        assert summary["candidates"] == 3
        assert summary["resolved"] == 2
        assert summary["new_discovered"] == 1
        assert summary["domains_with_errors"] == 1
        assert summary["domains_truncated"] == 0
        assert summary["status"] == "partial"

    @pytest.mark.asyncio
    async def test_summary_separates_generated_resolved_and_stored(
        self, connector_env, monkeypatch
    ):
        """A scan that discovered nothing has to say which of the three steps
        produced the zero: nothing generated, nothing registered, or nothing new."""
        connector = DNSTwistConnector()
        connector._request = AsyncMock(return_value=httpx.Response(200, json={}))
        payload = [
            {"domain": "brand-example.com", "fuzzer": "addition", "dns_a": ["198.51.100.4"]},
            {"domain": "brrand.example", "fuzzer": "repetition"},
        ]

        class FakeProcess:
            returncode = 0

            async def communicate(self):
                return json.dumps(payload).encode(), b""

        async def fake_spawn(*args, **kwargs):
            return FakeProcess()

        class FakeResolver:
            def __init__(self, **kwargs):
                pass

            async def query(self, *args, **kwargs):
                return []

        class FakeWriter:
            def close(self):
                return None

            async def wait_closed(self):
                return None

        monkeypatch.setattr(_dnsmodule.asyncio, "create_subprocess_exec", fake_spawn)
        monkeypatch.setattr(_dnsmodule.aiodns, "DNSResolver", FakeResolver)
        monkeypatch.setattr(
            _dnsmodule.asyncio,
            "open_connection",
            AsyncMock(return_value=(SimpleNamespace(), FakeWriter())),
        )
        # The resolved look-alike is one the platform already stores.
        connector.submit_findings = AsyncMock(return_value={"accepted": 0, "rejected": 1})

        _, summary = await connector.run_scan(
            {"job_id": "job-1", "params": {"domains": ["brand.example"]}}
        )

        assert summary["candidates"] == 2
        assert summary["resolved"] == 1
        assert summary["new_discovered"] == 0
        assert summary["domains_with_errors"] == 0


class TestTheQuotaBudgetHasOneHome:
    """AUD-022: the VirusTotal limits exist once, in the API that enforces them.

    ``connectors/dns_security/quota.py`` was a Redis guard nothing imported,
    carrying a second copy of the public tier's 4/minute and 500/day limits. A
    reader could tune the copy and believe the budget had moved, while the API
    still reserved against its own numbers. The fix is the deletion; these
    assertions fail while a second copy is back, so a future reader cannot
    reintroduce one by restoring a file.
    """

    def test_the_virustotal_budget_is_not_kept_in_the_connector_tree(self):
        assert not (_CONNECTORS / "dns_security" / "quota.py").exists()

        sources = [
            path
            for path in _CONNECTORS.rglob("*.py")
            if path.name != "test_connector_runtime.py"
        ]
        offenders = [
            str(path.relative_to(_ROOT))
            for path in sources
            if "quota:virustotal" in path.read_text(encoding="utf-8")
        ]
        assert offenders == []
