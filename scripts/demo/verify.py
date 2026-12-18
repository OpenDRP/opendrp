"""Verify a fresh demo without printing accounts, visitor data or credentials."""

import json
import sys
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check(base, version, email, password):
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
                return response.read(5)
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
        require([kpi[k] for k in ("total_assets", "total_phishing", "total_breaches")] == [15, 30, 16],
                "Incomplete showcase")
        require(api("jobs?size=25", token)["total"] >= 30, "Missing demo history")
        report = api("reports", token)["items"][0]
        require(api(f"reports/{report['id']}/download", token) == b"%PDF-", "PDF unavailable")
        print(session["user"]["role"], "verified dashboard, jobs and PDF")


if __name__ == "__main__":
    credentials = json.load(sys.stdin)
    check(sys.argv[1], sys.argv[2], credentials["email"], credentials["password"])
