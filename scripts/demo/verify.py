"""Verify a fresh demo without printing accounts, visitor data or credentials."""

import json
import sys
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def verify_walkthrough(api, token, kpi):
    from showcase_contract import ASSETS, HISTORY, JOBS, MODULES, check_history

    def require(ok, message):
        if not ok:
            raise RuntimeError(message)

    require(kpi["total_assets"] == ASSETS and kpi["total_phishing"] == HISTORY["phishing"][2]
            and kpi["total_breaches"] == HISTORY["breaches"][2], "Unexpected showcase totals")
    require(api("jobs?size=1", token)["total"] == JOBS, "Unexpected job total")
    registry = api("connectors/modules", token)["modules"]
    report_ids = set()
    for module, (job_type, _, _) in HISTORY.items():
        kinds = registry.get(module, {}).get("job_types") or [job_type]
        if module == "exposure":
            kinds = ["exposure.netlas", "exposure.netlas-endpoints", "exposure.shodan-endpoints"]
        jobs = api("jobs?size=50&job_type_in=" + ",".join(kinds), token)
        check_history(module, jobs)
        if module == "reports":
            report_ids = {row["result_summary"]["report_id"] for row in jobs["items"]}
    for module, count in MODULES.items():
        page = api("findings?size=50&module=" + module, token)
        require(page["total"] == len(page["items"]) == count
                and all(row["connector_name"] == "demo" for row in page["items"]), f"Invalid {module} examples")
    for module in ("dns", "exposure"):
        page = api(module + "/observations?size=50&source=demo", token)
        require(page["total"] == HISTORY[module][2], f"Invalid {module} examples")
    rows = api("phishing/threats?size=50&detection_source=demo&sort=confidence&order=desc", token)["items"]
    scores = [row["confidence"] for row in rows]
    require(len(rows) == HISTORY["phishing"][2] and len(set(scores)) >= 3 and scores == sorted(scores, reverse=True)
            and all(row["signals"] and row["sources"] == ["demo"] for row in rows), "Missing phishing evidence")
    reports = api("reports", token)["items"]
    require(len(reports) == HISTORY["reports"][2] and {r["id"] for r in reports} == report_ids,
            "Report history does not match PDFs")
    for report in reports:
        require(report["status"] == "completed" and api(f"reports/{report['id']}/download", token),
                "PDF unavailable")


def check(base, version, email, password, *, candidate=False):
    if base not in ("http://127.0.0.1:3000", "https://demo.opendrp.dev"):
        raise ValueError("Unexpected demo origin")
    client = build_opener(NoRedirect())

    def api(path, token=None, body=None, expected=200):
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body).encode()
        try:
            response = client.open(Request(base + "/api/v1/" + path, payload, headers), timeout=25)
        except HTTPError as exc:
            if exc.code == expected == 403:
                return None
            raise RuntimeError(f"Unexpected HTTP {exc.code} for {path}") from None
        with response:
            if response.status != expected:
                raise RuntimeError(f"Expected HTTP {expected} for {path}")
            if path.endswith("/download"):
                pdf = response.read(32 * 1024 * 1024)
                return pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF")
            return json.load(response)

    def require(ok, message):
        if not ok:
            raise RuntimeError(message)

    require(api("health")["version"] == version, "Version mismatch")
    require(api("ready")["status"] == "ready", "Demo unavailable")
    with client.open(base + "/", timeout=20) as page:
        require(b"Synthetic demo data" in page.read(), "Missing demo notice")
    viewers = [api("auth/demo-login", body={}) for _ in range(2)]
    for guest in viewers:
        require(guest["user"]["role"] == "viewer", "Guest role mismatch")
        token = guest["access_token"]
        require(api("auth/me", token)["last_login_at"] is None, "Shared profile not private")
        for path in ("auth/sessions", "auth/security-activity"):
            require(api(path, token) == [], "Guest history not private")
        for path in ("audit/actions", "audit/logs", "users"):
            api(path, token, expected=403)
    print("Two guest sessions isolated, audit and user directory denied")
    admin = api("auth/login", body={"email": email, "password": password})
    require(admin["user"]["role"] == "admin", "Administrator required")
    audit = api("audit/logs?action=auth.login.success&user_id=" + viewers[0]["user"]["id"], admin["access_token"])
    require(audit["total"] >= 2, "Admin audit missing guest logins")
    for session in (viewers[0], admin):
        token = session["access_token"]
        stats = api("dashboard/stats", token)
        kpi = stats["kpi"]
        require(not stats["platform"]["audit_degraded"], "Audit degraded")
        if candidate or version != "0.11.0":
            require(session["user"].get("is_showcase"), "Expected synthetic demo mode")
            require(bool(session["user"].get("is_demo_guest")) == (session is viewers[0]), "Guest flag mismatch")
            verify_walkthrough(api, token, kpi)
            print(session["user"]["role"], "verified five histories, findings, evidence and PDFs")
            continue
        require([kpi[k] for k in ("total_assets", "total_phishing", "total_breaches")] == [15, 30, 16],
                "Incomplete showcase")
        require(api("jobs?size=25", token)["total"] >= 30, "Missing demo history")
        report = api("reports", token)["items"][0]
        require(api(f"reports/{report['id']}/download", token), "PDF unavailable")
        print(session["user"]["role"], "verified dashboard, jobs and PDF")


if __name__ == "__main__":
    credentials = json.load(sys.stdin)
    check(sys.argv[1], sys.argv[2], credentials["email"], credentials["password"], candidate="--candidate" in sys.argv[3:])
