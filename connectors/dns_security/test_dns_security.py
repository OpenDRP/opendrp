from __future__ import annotations

from unittest.mock import AsyncMock

import httpx
import pytest

from datetime import datetime, timedelta, timezone
import dns_builtin
from dns_builtin import RDAPConnector, ResolverConnector, Registry
from dns_common import DNSConnector, _domain


def test_domain_validation_canonicalizes_idna_and_rejects_urls():
    assert _domain("WWW.Example.COM.") == "www.example.com"
    assert _domain("https://example.com/path") is None
    assert _domain("bad..example.com") is None


def mock_transport(monkeypatch, handler):
    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: original(transport=httpx.MockTransport(handler), **kwargs))
    monkeypatch.setattr("asyncio.sleep", AsyncMock())


def make_connector(cls, env=None):
    connector = cls.__new__(cls)
    connector.env = env or {}
    connector._errors = []
    connector._client_timeout = httpx.Timeout(1)
    return connector


@pytest.mark.asyncio
async def test_resolver_submits_complete_rrset_instead_of_overwriting_members(monkeypatch):
    class Answer(list):
        rrset = type("RRset", (), {"ttl": 60})()
    resolver = type("Resolver", (), {"resolve": lambda self, domain, kind, **kwargs: Answer(["203.0.113.2", "203.0.113.1"]) if kind == "A" else Answer()})()
    monkeypatch.setattr("dns_builtin.dns.resolver.Resolver", lambda **kwargs: resolver)
    connector = make_connector(ResolverConnector)
    rows = await connector._run_resolver(["egov.kz"])
    assert len(rows) == 1
    assert rows[0]["value"] == "203.0.113.1; 203.0.113.2"
    assert rows[0]["metadata"]["record_values"] == ["203.0.113.1", "203.0.113.2"]
    assert rows[0]["metadata"]["source_domain"] == "egov.kz"


@pytest.mark.asyncio
async def test_extended_resolver_reads_spf_and_dmarc_without_widening_the_budget(monkeypatch):
    """F-08: the mail authorization a domain publishes is part of its posture.

    TXT was allowed by the core schema but never queried, so DMARC and SPF changes
    were invisible. Both are fetched as ordinary RRsets under the name that holds
    them - the domain for SPF, `_dmarc.<domain>` for the policy - while the row keeps
    the scanned asset in `source_domain` so it stays linked to it.
    """
    asked = []

    class Answer(list):
        rrset = type("RRset", (), {"ttl": 300})()

    def resolve(self, name, kind, **kwargs):
        asked.append((name, kind))
        if kind != "TXT":
            return Answer()
        if name.startswith("_dmarc."):
            return Answer(["v=DMARC1; p=reject; rua=mailto:dmarc@egov.kz"])
        return Answer(["v=spf1 include:_spf.egov.kz -all"])

    resolver = type("Resolver", (), {"resolve": resolve})()
    monkeypatch.setattr("dns_builtin.dns.resolver.Resolver", lambda **kwargs: resolver)
    connector = make_connector(ResolverConnector, {"DNS_SECURITY_RESOLVER_EXTENDED": "true"})
    rows = await connector._run_resolver(["egov.kz"])

    assert asked == [
        ("egov.kz", "A"), ("egov.kz", "AAAA"), ("egov.kz", "CNAME"),
        ("egov.kz", "NS"), ("egov.kz", "MX"), ("egov.kz", "CAA"), ("egov.kz", "TXT"),
        ("_dmarc.egov.kz", "TXT"),
    ]
    assert [row["subject"] for row in rows] == ["egov.kz", "_dmarc.egov.kz"]
    assert rows[0]["metadata"]["record_values"] == ["v=spf1 include:_spf.egov.kz -all"]
    assert rows[1]["metadata"]["source_domain"] == "egov.kz"
    assert rows[1]["record_type"] == "TXT"

    # Explicit opt-out still asks the three address records only (extended is default-on since v0.9.0).
    asked.clear()
    assert (
        await make_connector(
            ResolverConnector, {"DNS_SECURITY_RESOLVER_EXTENDED": "false"}
        )._run_resolver(["egov.kz"])
        == []
    )
    assert asked == [("egov.kz", "A"), ("egov.kz", "AAAA"), ("egov.kz", "CNAME")]


@pytest.fixture
def registry(monkeypatch):
    rule = Registry("registry.example", "https://registry.example/terms",
                    datetime.now(timezone.utc) + timedelta(days=1), 1, 10, 60)
    monkeypatch.setitem(dns_builtin.REGISTRIES, "kz", rule)
    monkeypatch.setattr(dns_builtin, "resolve_public_ips", lambda host: ("203.0.113.1",))
    return rule


@pytest.mark.asyncio
async def test_rdap_unknown_and_expired_policy_never_resolve(monkeypatch):
    calls = []
    monkeypatch.setattr(dns_builtin, "resolve_public_ips", lambda host: calls.append(host))
    monkeypatch.setitem(dns_builtin.REGISTRIES, "expired", Registry(
        "registry.example", "https://registry.example/terms", datetime.now(timezone.utc), 1, 1, 1))
    connector = make_connector(RDAPConnector)
    _, summary = await connector.run_scan({"params": {"domains": ["one.invalid", "two.expired"]}})
    assert summary["status"] == "skipped"
    assert summary["reason"] == "rdap_registry_not_approved"
    assert summary["domains_scanned"] == 0 and not calls


@pytest.mark.asyncio
async def test_rdap_policy_cache_and_rate_limit(monkeypatch, registry):
    requests = []
    def handler(request):
        requests.append(request)
        assert request.headers["Host"] == "registry.example"
        assert request.extensions["sni_hostname"] == "registry.example"
        assert request.url.host == "203.0.113.1"
        return httpx.Response(200, json={"events": [{"eventAction": "expiration", "eventDate": "2027-01-01T00:00:00Z"}]})
    mock_transport(monkeypatch, handler)
    connector = make_connector(RDAPConnector)
    rows = await connector._run_rdap(["egov.kz", "extra.kz"])
    assert connector._errors == ["rdap_rate_limited"]
    assert rows[0]["expires_at"] == "2027-01-01T00:00:00+00:00"
    assert await connector._run_rdap(["egov.kz"]) == rows
    monkeypatch.delitem(dns_builtin.REGISTRIES, "kz")
    assert await connector._run_rdap(["egov.kz"]) == []
    assert len(requests) == 1


@pytest.mark.asyncio
async def test_rdap_records_the_registrations_own_status_and_dnssec(monkeypatch, registry):
    """F-07: the registry's statement about the registration, not only its dates.

    RDAP spells EPP statuses as prose and registries spell them in camel case; the
    stored token is the same either way, so the core's rule compares values and not
    spellings. An answer without `status`/`secureDNS` stores neither key, because an
    absent field is silence and not a removal.
    """
    silent = {"on": False}

    def handler(request):
        if silent["on"]:
            return httpx.Response(200, json={"events": [], "status": "active", "secureDNS": {}})
        return httpx.Response(200, json={
            "events": [{"eventAction": "expiration", "eventDate": "2027-01-01T00:00:00Z"}],
            "status": ["client transfer prohibited", "clientHold", "clientHold"],
            "secureDNS": {"delegationSigned": True},
        })
    mock_transport(monkeypatch, handler)
    rows = await make_connector(RDAPConnector)._run_rdap(["egov.kz"])
    assert rows[0]["metadata"]["epp_status"] == ["clienthold", "clienttransferprohibited"]
    assert rows[0]["metadata"]["secure_dns"] is True

    silent["on"] = True
    quiet = await make_connector(RDAPConnector)._run_rdap(["egov.kz"])
    assert quiet == []


@pytest.mark.asyncio
async def test_rdap_redirect_to_internal_destination_is_blocked(monkeypatch, registry):
    requests = []
    def handler(request):
        requests.append(request)
        return httpx.Response(302, headers={"Location": "https://internal.example/domain/egov.kz"})
    mock_transport(monkeypatch, handler)
    connector = make_connector(RDAPConnector)
    failed = await connector._run_rdap(["egov.kz"])
    assert failed == []
    assert len(requests) == 1
    assert connector._errors == ["rdap_redirect_blocked"]


@pytest.mark.asyncio
async def test_core_rejection_cannot_be_reported_as_success():
    connector = make_connector(DNSConnector)
    connector.submit_findings = AsyncMock(return_value={"accepted": 0, "rejected": 1})
    with pytest.raises(RuntimeError, match="core_rejected_dns_observations"):
        await connector.submit_observations("job-1", [{"subject": "egov.kz"}])


@pytest.mark.parametrize("cls", [ResolverConnector, dns_builtin.TLSProbeConnector])
def test_builtin_readiness_without_a_provider(cls):
    worker = cls(env={
        "CORE_URL": "https://core.invalid",
        "CONNECTOR_NAME": cls.NAME,
        "CONNECTOR_TYPE": "dns",
        "CONNECTOR_TOKEN": "fixture",
        "CONNECTOR_JOB_TYPE": cls.JOB_TYPE,
        "CONNECTOR_ASSET_TYPES": "domain",
    })
    payload = worker.readiness_payload()
    assert payload["capabilities"] == ["hostname"]
    assert not payload["credentials_configured"]


@pytest.mark.asyncio
async def test_rdap_empty_result_is_not_success(monkeypatch, registry):
    mock_transport(monkeypatch, lambda request: httpx.Response(200, json={}))
    worker = make_connector(RDAPConnector)
    _, summary = await worker.run_scan({"params": {"domains": ["egov.kz"]}})
    assert summary["status"] == "error"
    assert summary["error_code"] == "rdap_no_data"
    assert summary["observations"] == 0
