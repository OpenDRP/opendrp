"""Seed one installation and verify the same data after upgrade and recovery."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import e2e_smoke as smoke  # noqa: E402


def download(client, report):
    for _ in range(60):
        request = urllib.request.Request(
            f"{smoke.API}/api/v1/reports/{report}/download",
            headers={"Authorization": f"Bearer {client.token}"},
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                body = response.read()
        except urllib.error.HTTPError as exc:
            if exc.code not in (400, 404, 409, 422):
                raise
            time.sleep(2)
            continue
        if not body.startswith(b"%PDF-"):
            raise ValueError("Not a PDF")
        return hashlib.sha256(body).hexdigest()
    raise TimeoutError("Report did not finish")


def exercise(client, count):
    """Run a bounded inventory and reporting check on the disposable runner."""
    before = client.json("GET", "/api/v1/assets?asset_type=domain&size=1")["total"]
    items = [
        {"asset_type": "domain", "asset_value": f"load-{i}.example", "criticality": "high"}
        for i in range(before, count)
    ]
    imported = client.json("POST", "/api/v1/assets/import", body={"items": items})
    if imported["created"] != len(items):
        raise ValueError("Import did not create the expected inventory")
    inventory = client.json("GET", "/api/v1/assets?asset_type=domain&size=1")["total"]
    if inventory != count:
        raise ValueError("Wrong inventory size")

    def report(index):
        start = time.monotonic()
        job = client.json("POST", "/api/v1/reports/generate", body={"report_name": f"CI {count} {index}"})
        download(client, job["report_id"])
        return round(time.monotonic() - start, 2)

    workers = count // 25
    with ThreadPoolExecutor(max_workers=workers) as pool:
        jobs = [pool.submit(report, i) for i in range(workers)]
        while not all(job.done() for job in jobs):
            if client.json("GET", "/api/v1/ready")["status"] != "ready":
                raise ValueError("API lost readiness during report generation")
            time.sleep(0.5)
        print(f"{count} domains, {workers} PDFs, seconds per report: {[job.result() for job in jobs]}")


def main(mode, version, state):
    client = smoke.Client(smoke.API)
    smoke.sign_in(client)
    if client.json("GET", "/api/v1/health")["version"] != version:
        raise ValueError("Wrong running version")
    ready = client.json("GET", "/api/v1/ready")
    if ready["status"] != "ready" or ready["audit_degraded"] is not False:
        raise ValueError("Unhealthy stack")
    if mode == "seed":
        asset = client.json("POST", "/api/v1/assets", body={
            "asset_type": "domain", "asset_value": "upgrade.example", "criticality": "high",
        })
        report = client.json("POST", "/api/v1/reports/generate", body={"report_name": "CI recovery"})["report_id"]
        state.write_text(json.dumps({"asset": asset["id"], "report": report, "sha256": download(client, report)}))
    if mode == "load":
        for count in (50, 100):
            exercise(client, count)
    expected = json.loads(state.read_text())
    stored = client.json("GET", "/api/v1/assets/" + expected["asset"])
    if stored["asset_value"] != "upgrade.example" or download(client, expected["report"]) != expected["sha256"]:
        raise ValueError("Asset or PDF changed")
    print(f"{version} {mode}: administrator, asset, readiness and PDF verified")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], Path(sys.argv[3]))
