"""Synthetic catalog, operator and recovery checks without provider access."""
from datetime import timedelta, datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import addons as policy
from app.models import Connector, SourceAccount
from app.services import addons

spec = importlib.util.spec_from_file_location("installer", Path(__file__).parents[2] / "scripts/addons.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)
URL = "/api/v1/connectors/addons"


def release(version="0.2.0", digit="1"):
    digest = "sha256:" + digit * 64
    return {
        "package": "hibp", "platform": policy.CATALOG_PLATFORM, "schema": 1, "settings": ["HIBP_API_KEY"],
        "version": version, "image": policy.DESCRIPTOR["image"] + "@" + digest, "state": "stateless",
        "records": {policy.NAME: {**policy.PREVIEW, "version": version, "image_digest": digest}},
        "evidence": {"run": 12, "tests": "success", "commit": "1" * 40, "archive": "2" * 64,
                     **dict.fromkeys(["smoke", "trivy", "sbom", "provenance"], digest)},
    }


@pytest.fixture(autouse=True)
def reviewed(monkeypatch):
    monkeypatch.setattr(policy, "today", lambda: policy.date(2026, 12, 18))


@pytest.mark.parametrize("change", [
    {"image": "other:latest"}, {"schema": True}, {"settings": ["DOCKER_HOST"]},
    {"platform": "0.10.0"}, {"platform": "0.11.1"}, {"records": {}}, {"command": "unexpected"}, {"evidence": {}},
])
def test_release_boundary(change):
    with pytest.raises(policy.Refused):
        policy.validate({**release(), **change})


@pytest.mark.parametrize("field", ["commercial", "sdk", "terms", "function", "rate", "image_digest"])
def test_unreviewed_terms(field):
    entry = release()
    entry["records"][policy.NAME][field] = "unknown"
    with pytest.raises(policy.Refused):
        policy.validate(entry)


def test_catalog_contract_is_independent_of_the_application_patch():
    assert policy.CATALOG_PLATFORM == "0.12.0"
    assert len(policy.CATALOG) == 17
    assert sum(len(d["functions"]) for d in policy.CATALOG.values()) == 22
    assert {(d["platform"], d["sdk"], d["schema"], d["protocol"]) for d in policy.CATALOG.values()} == {
        ("0.12.0", "0.12.0", 1, 2)
    }
    assert set(policy.INSTALLABLE) == {"hibp", "urlhaus", "openphish", "ransomware-live"}
    assert {k: len(d["plans"]) for k, d in policy.OPTIONAL.items() if d["plans"]} == {
        "ctlogs": 2, "hudsonrock": 2, "search": 3, "virustotal": 2,
    }
    for slug, descriptor in policy.CATALOG.items():
        if slug in policy.INSTALLABLE:
            assert descriptor["version"] == "0.2.0"
        else:
            assert all(f["commercial"] == "unverified" for f in descriptor["functions"])
            with pytest.raises(policy.Refused):
                policy.validate({**release(), "package": slug})


@pytest.mark.parametrize("slug", policy.INSTALLABLE)
@pytest.mark.parametrize("version", ["0.1.0", "0.1.1", "0.1.99", "0.2.1", "0.3.0", "1.0.0"])
def test_self_consistent_version_is_not_catalog_authority(slug, version):
    entry = release() if slug == "hibp" else feed_release(slug)
    record = entry["records"][policy.NAMES[slug]]
    assert record["sdk"] == "0.12.0"
    entry["version"] = record["version"] = version
    with pytest.raises(policy.Refused):
        policy.validate(entry)


def test_replacement_digest_does_not_inherit_trust(tmp_path):
    original, replacement = release(), release(digit="2")
    path = tmp_path / "catalog.json"
    cli.write(path, original)
    trusted = hashlib.sha256(path.read_bytes()).hexdigest()
    cli.write(path, replacement)
    with pytest.raises(cli.Refused, match="checksum"):
        cli.fragment(path, trusted)
    with pytest.raises(policy.Refused, match="evidence"):
        policy.validate({**replacement, "evidence": original["evidence"]})


@pytest.mark.parametrize("slug", policy.INSTALLABLE)
def test_reviewed_images_require_current_sdk(slug, tmp_path):
    def read_fragment(value):
        path = tmp_path / "catalog.json"
        data = json.dumps(value).encode()
        path.write_bytes(data)
        return cli.fragment(path, hashlib.sha256(data).hexdigest())

    entry = release() if slug == "hibp" else feed_release(slug)
    record = policy.validate(entry)
    assert record["sdk"] == "0.12.0"
    assert read_fragment(entry) == entry
    for change in ({"sdk": "0.11.1"}, {"sdk": "0.11.2"}, {"protocol": 3}, {"schema": 2}):
        altered = {**entry, "records": {policy.NAMES[slug]: {**record, **change}}}
        with pytest.raises(policy.Refused):
            policy.validate(altered)
        with pytest.raises(cli.Refused):
            read_fragment(altered)


def test_closed_compose():
    services = cli.compose_file(release())["services"]
    assert list(services) == ["addon-hibp"]
    worker = services[cli.SERVICE]
    assert worker["image"] == release()["image"]
    assert worker["networks"] == ["opendrp-connectors"]
    assert set(worker["environment"]) == {"CORE_URL"}
    assert all(v["read_only"] and v["target"].startswith("/run/opendrp/") for v in worker["volumes"])
    assert "docker.sock" not in json.dumps(worker)
    assert cli.compose_file(None) == {"services": {}}


def test_expiration_and_unsupported_license(monkeypatch):
    monkeypatch.setattr(policy, "today", lambda: policy.date(2027, 6, 18))
    assert policy.policy_error(policy.PREVIEW)
    for label in ("non-commercial", "unverified"):
        assert policy.policy_error({**policy.PREVIEW, "commercial": label})


class FakeHost(cli.Host):
    selected = None
    fail = False

    def bridge(self, action, **payload):
        if action == "status":
            return {"fingerprint": self.selected, "state": "disabled"}
        if action == "select":
            if self.fail:
                self.fail = False
                raise policy.Refused("interrupted")
            self.selected = policy.fingerprint(policy.validate(payload["entry"]))
        if action == "remove":
            self.selected = None
        return {"ok": True}

    def prepare(self, entry):
        assert policy.validate(entry)


def command(host, action, entry=None, **kw):
    path = host.root / "catalog.json"
    cli.write(path, entry or release())
    opts = {"action": action, "catalog": path, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "dry_run": False, **kw}
    return host.execute(SimpleNamespace(**opts))


def test_install_update_rollback_interrupt_and_remove(tmp_path, monkeypatch):
    host = FakeHost(tmp_path)
    env = tmp_path / ".env"
    env.write_text("COMPOSE_PROFILES=backup\n")
    command(host, "install", dry_run=True)
    assert not host.home.exists()
    with cli.exclusive(host.home):
        with pytest.raises(policy.Refused):
            command(host, "install", sha256="c" * 64)
        command(host, "install")
        assert not command(host, "install")["changed"]
        before = cli.read(host.home / "selection.json")
        updated = release("0.2.1", "3")
        with pytest.raises(policy.Refused):
            command(host, "update", updated)
        assert cli.read(host.home / "selection.json") == before

        # Exercise the transaction with a synthetic second reviewed release.
        validate = policy.validate

        def reviewed_pair(entry):
            if entry == updated:
                return updated["records"][policy.NAME]
            return validate(entry)

        monkeypatch.setattr(policy, "validate", reviewed_pair)
        host.fail = True
        with pytest.raises(policy.Refused):
            command(host, "update", updated)
        assert cli.read(host.home / "selection.json") == before
        command(host, "update", updated)
        command(host, "rollback")
        assert cli.read(host.home / "selection.json")["entry"] == release()
        cli.write(host.home / "pending.json", before)
        with pytest.raises(policy.Refused):
            command(host, "install")
        command(host, "recover")
        assert cli.read(host.home / "selection.json") == before
        cli.write(host.home / "verified.json", {"key": "retained"})
        command(host, "remove")
        assert cli.read(host.home / "verified.json")["key"] == "retained"
        command(host, "install")
        assert env.read_text() == "COMPOSE_PROFILES=backup\n"


@pytest.mark.parametrize("action", ["activate", "update", "rollback", "recover"])
def test_legacy_selection_cannot_start_or_restore_a_worker(tmp_path, action):
    host = cli.Host(tmp_path)
    host.home.mkdir(mode=0o700)
    old = release("0.1.1")
    old["platform"] = "0.11.0"
    old["records"][policy.NAME]["sdk"] = "0.11.1"
    cli.write(host.home / "selection.json", {"entry": old})
    if action == "recover":
        cli.write(host.home / "pending.json", {"entry": old})
    before = {p: p.read_bytes() for p in host.home.iterdir()}

    def unexpected(*args, **kwargs):
        pytest.fail("The legacy selection must fail before contacting the platform or Docker")

    host.bridge = host.docker = unexpected
    with pytest.raises(cli.Refused):
        command(host, action)
    assert {p: p.read_bytes() for p in host.home.iterdir()} == before


def test_verification_is_bound_to_key_account_and_record(tmp_path):
    key = tmp_path / "key"
    key.write_text("ab" * 16)
    path = tmp_path / "proof"
    status = {"account": "a", "fingerprint": "f", "record": policy.PREVIEW}
    proof = {"account": "a", "record": "f", "key_sha256": hashlib.sha256(key.read_bytes()).hexdigest(),
             "reference": "synthetic", "verified_on": "2026-12-18", "expires": "2027-01-01"}
    cli.write(path, proof)
    assert cli.check_review(path, key, status)["grant"]["account"] == "a"
    for field in proof:
        cli.write(path, {**proof, field: ""})
        with pytest.raises(ValueError):
            cli.check_review(path, key, status)


async def registry(db):
    acct = SourceAccount(source_id="hibp", name="default", policy={"approved": True})
    db.add(acct)
    await db.flush()
    conn = Connector(name=policy.NAME, provider="hibp", connector_type="breaches",
                     status="disabled", source_account_id=acct.id, default_job_type="breaches.hibp")
    db.add(conn)
    await db.commit()
    return conn, acct


@pytest.mark.asyncio
async def test_viewer_and_admin(client, db_session, auth_headers_admin, auth_headers_viewer):
    conn, acct = await registry(db_session)
    preview = (await client.get(URL, headers=auth_headers_viewer)).json()
    assert preview["state"] == "not_installed" and preview["fingerprint"] is None
    with pytest.raises(policy.Refused):
        await addons.change(db_session, "select", {"entry": release("0.1.1")})
    await addons.change(db_session, "select", {"entry": release()})
    status = (await client.get(URL, headers=auth_headers_admin)).json()
    assert status["state"] == "unconfigured" and not status["can_activate"]
    assert status["record"]["version"] == "0.2.0" and status["fingerprint"]
    for method, suffix, body in [
        ("patch", f"/{conn.id}/status", {"status": "enabled"}),
        ("post", f"/{conn.id}/token", {}),
    ]:
        response = await client.request(method, "/api/v1/connectors" + suffix, headers=auth_headers_admin, json=body)
        assert response.status_code == 400
    old = {**status["record"], "version": "0.1.1", "sdk": "0.11.1"}
    with pytest.raises(policy.Refused, match="Selection changed"):
        await addons.change(db_session, "consent", {"fingerprint": policy.fingerprint(old)})
    consent = {"allow": True, "fingerprint": status["fingerprint"]}
    path = URL + "/hibp/consent"
    assert (await client.put(path, json=consent, headers=auth_headers_viewer)).status_code == 403
    assert (await client.put(path, json={**consent, "entitlement": True}, headers=auth_headers_admin)).status_code == 422
    assert (await client.put(path, json=consent, headers=auth_headers_admin)).status_code == 200
    assert not (await client.get(URL, headers=auth_headers_admin)).json()["can_activate"]
    with pytest.raises(policy.Refused):
        await addons.change(db_session, "activate", consent)
    grant = {"account": str(acct.id), "record": consent["fingerprint"], "expires": "2027-01-01"}
    data = {**consent, "grant": grant}
    await addons.change(db_session, "verify", data)
    token = (await addons.change(db_session, "activate", data))["token"]
    assert token not in (await client.get(URL, headers=auth_headers_viewer)).text
    assert (await client.get(URL, headers=auth_headers_admin)).json()["state"] == "offline"
    registration = {
        "name": policy.NAME, "connector_type": "breaches", "default_job_type": "breaches.hibp",
        "api_version": "0.12.0", "protocol_version": 2, "info": {"version": "0.12.0"},
    }
    register = "/api/v1/connectors/register"
    headers = {"X-Connector-Token": token}
    for change in ({"api_version": "0.11.1"}, {"info": {"version": "0.11.1"}}):
        refused = await client.post(register, headers=headers, json={**registration, **change})
        assert refused.status_code == 400
        assert "approved package" in refused.text
    accepted = await client.post(register, headers=headers, json=registration)
    assert accepted.status_code == 200
    assert accepted.json()["api_version"] == "0.12.0"
    conn.last_seen_at = datetime.now(timezone.utc)
    conn.readiness = {"credentials_configured": True, "capabilities": ["domain"]}
    assert policy.describe(conn, acct)["state"] == "running"
    conn.readiness = {**conn.readiness, "provider_error": "rate_limited"}
    assert policy.describe(conn, acct)["state"] == "degraded"
    conn.last_seen_at -= timedelta(minutes=10)
    assert policy.describe(conn, acct)["state"] == "offline"
    acct.policy = {"approved": False}
    assert policy.describe(conn, acct)["state"] == "blocked"
    await addons.change(db_session, "disable", {})
    assert policy.describe(conn, acct)["state"] == "disabled" and not conn.has_token
    await addons.change(db_session, "remove", {})
    assert policy.describe(conn, acct)["retained"]
    await addons.change(db_session, "select", {"entry": release()})
    assert not policy.describe(conn, acct)["approved"]


@pytest.mark.parametrize("count,expected", [(None, "no_data"), (0, "zero_matches"), (2, "matches")])
def test_empty_and_no_data(count, expected):
    job = SimpleNamespace(status="success", result_summary={"findings": count})
    assert policy.describe(None, None, job)["last_result"] == expected


def feed_release(slug, digit="1"):
    entry = release(digit=digit)
    digest = entry["image"].split("@")[1]
    entry.update(package=slug, settings=[], image=policy.CATALOG[slug]["image"] + "@" + digest,
                 records={policy.NAMES[slug]: {**policy.preview(slug), "version": entry["version"],
                                              "image_digest": digest}})
    return entry


def test_independent_overlays(tmp_path):
    (tmp_path / cli.PRIVATE).mkdir()
    hosts = {slug: cli.Host(tmp_path, slug) for slug in policy.INSTALLABLE}
    for slug, host in hosts.items():
        host.update_overlay(release() if slug == "hibp" else feed_release(slug))
    before = cli.read(tmp_path / cli.OVERLAY)["services"]
    assert set(before) == {"addon-" + slug for slug in hosts}
    hosts["urlhaus"].update_overlay(feed_release("urlhaus", "2"))
    hosts["openphish"].update_overlay(None)
    after = cli.read(tmp_path / cli.OVERLAY)["services"]
    assert "addon-openphish" not in after
    assert after["addon-urlhaus"] != before["addon-urlhaus"]
    for slug in ("hibp", "ransomware-live"):
        assert before["addon-" + slug] == after["addon-" + slug]
    with pytest.raises(policy.Refused):
        hosts["urlhaus"].recover({"entry": release()})


@pytest.mark.asyncio
async def test_independent_feeds(client, db_session, auth_headers_viewer, monkeypatch):
    from app.models import Job
    from app.services import connector_service
    from unittest.mock import AsyncMock
    monkeypatch.setattr(connector_service, "get_module", AsyncMock(return_value=SimpleNamespace(enabled=True)))
    monkeypatch.setattr(connector_service, "release_scan_slot", AsyncMock())
    async def catalog():
        response = await client.get(URL + "/catalog", headers=auth_headers_viewer)
        assert response.status_code == 200
        return {row["package"]: row for row in response.json()}

    rows = await catalog()
    assert len(rows) == 16
    assert all(row["state"] == "blocked" for slug, row in rows.items() if slug not in policy.FEEDS)
    assert len(rows["shodan"]["functions"]) == 3 and len(rows["netlas"]["functions"]) == 4
    assert rows["crtsh"]["functions"] != rows["ctlogs"]["functions"]
    for slug in policy.FEEDS:
        assert rows[slug]["state"] == "not_installed"
        entry = feed_release(slug)
        fp = policy.fingerprint(policy.validate(entry))
        data = {"package": slug, "fingerprint": fp, "entry": entry,
                "grant": {"account": slug, "record": fp, "expires": "2027-01-01", "daily_budget": 1}}
        await addons.change(db_session, "select", data)
        await addons.change(db_session, "verify", data)
        with pytest.raises(policy.Refused):
            await addons.change(db_session, "activate", data)
        await addons.change(db_session, "consent", data)
        await addons.change(db_session, "activate", data)
        conn = await addons.load(db_session, slug=slug)
        conn.readiness = {"credentials_configured": True, "capabilities": ["snapshot"]}
        service = connector_service.ConnectorService(db_session)
        for attempt in range(2):
            job = Job(connector_id=conn.id, job_type=conn.default_job_type, params={})
            db_session.add(job)
            await db_session.commit()
            claimed = await service.claim_work(conn)
            if attempt == 0:
                assert claimed == job
            else:
                assert claimed is None and job.status == "skipped"
        assert conn.addon["usage"]["count"] == 1
    await addons.change(db_session, "disable", {"package": "openphish"})
    rows = await catalog()
    assert rows["openphish"]["state"] == "disabled"
    for slug in ("urlhaus", "ransomware-live"):
        assert rows[slug]["state"] == "running"
        assert rows[slug]["last_result"] == "skipped"


@pytest.mark.asyncio
async def test_catalog_only_names_cannot_be_provisioned(client, auth_headers_admin):
    response = await client.post("/api/v1/connectors/provision", headers=auth_headers_admin,
                                 json={"name": "phishing-shodan", "connector_type": "phishing"})
    assert response.status_code == 400
    assert "host package installer" in response.text


@pytest.mark.parametrize("slug", policy.FEEDS)
def test_export_review_binds_one_snapshot_and_package(tmp_path, slug):
    entry = feed_release(slug)
    record = policy.validate(entry)
    fp = policy.fingerprint(record)
    status = {"record": record, "fingerprint": fp}
    source = tmp_path / "snapshot"
    source.write_bytes(b"sample export")
    evidence = tmp_path / "review.json"
    review = {"account": slug, "record": fp, "expires": "2027-01-01", "verified_on": "2026-12-18",
              "reference": "synthetic", "daily_budget": 5, "snapshot_sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
    for invalid in ({"account": "hibp"}, {"record": "wrong"}, {"daily_budget": 0},
                    {"daily_budget": True}, {"expires": "2026-12-18"}, {"reference": ""}):
        evidence.write_text(json.dumps({**review, **invalid}))
        with pytest.raises(policy.Refused):
            cli.check_export(evidence, source, status)
    evidence.write_text(json.dumps(review))
    verified, content = cli.check_export(evidence, source, status)
    assert content == source.read_bytes() and verified["grant"]["account"] == slug
    source.write_bytes(b"changed export")
    with pytest.raises(policy.Refused):
        cli.check_export(evidence, source, status)
