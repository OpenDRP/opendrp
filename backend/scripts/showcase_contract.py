"""Frozen walkthrough totals shared by the seeder, acceptance tests and CD."""

ASSETS = 24
MODULES = {"brand_abuse": 10, "leaks": 6, "threat_feeds": 12}
# Section -> (supported job type, completed runs, total rows represented).
HISTORY = {
    "dns": ("dns.resolver", 21, 40),
    "phishing": ("phishing.dnstwist", 30, 45),
    "breaches": ("breaches.hibp", 24, 24),
    "exposure": ("exposure.netlas", 12, 12),
    "reports": ("report.generate", 3, 3),
}
JOBS = sum(runs for _, runs, _ in HISTORY.values())


def check_history(section, jobs):
    """Check the actual page returned for a module, including its timeline."""
    kind, runs, total = HISTORY[section]
    rows = jobs["items"]
    if jobs["total"] != runs or len(rows) != runs:
        raise RuntimeError(f"Missing {section} history")
    if len({job["id"] for job in rows}) != runs:
        raise RuntimeError(f"Duplicate {section} history")
    created = [job["created_at"] for job in rows]
    if created != sorted(created, reverse=True) or any(
        row["job_type"] != kind or row["status"] != "success" or row["created_by"] is not None
        or not row["params"]["synthetic"] or not row["result_summary"]["synthetic"]
        or not row["created_at"] <= row["started_at"] <= row["finished_at"]
        for row in rows
    ):
        raise RuntimeError(f"Invalid {section} timeline")
    if section != "reports" and sum(row["result_summary"]["findings"] for row in rows) != total:
        raise RuntimeError(f"Invalid {section} results")
