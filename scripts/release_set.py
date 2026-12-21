"""Bind a release to a successful main build and its scanned image digests."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path


def run(*args: str) -> str:
    return subprocess.check_output(args, text=True).strip()


def api(path: str):
    return json.loads(run("gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}"))


def require_ci(sha: str) -> None:
    if not re.fullmatch("[0-9a-f]{40}", sha) or api("commits/main")["sha"] != sha:
        raise ValueError("The tag must point at the current main commit")
    runs = api(f"actions/workflows/ci.yml/runs?event=push&branch=main&head_sha={sha}&per_page=1")["workflow_runs"]
    if not runs:
        raise ValueError("No CI push run for this commit")
    ci = runs[0]
    expected = {"event": "push", "head_branch": "main", "head_sha": sha, "status": "completed", "conclusion": "success"}
    if any(ci.get(key) != value for key, value in expected.items()):
        raise ValueError("Latest main CI run did not complete successfully")
    jobs = api(f"actions/runs/{ci['id']}/jobs?filter=latest&per_page=100")["jobs"]
    if [j["conclusion"] for j in jobs if j["name"] == "ci-required"] != ["success"]:
        raise ValueError("Required CI gate missing or unsuccessful")
    if os.environ.get("REQUIRE_MIGRATION_PROOF") == "1":
        if [j["conclusion"] for j in jobs if j["name"] == "migration-rollback"] != ["success"]:
            raise ValueError("Release requires successful one-time migration and rollback on this commit")
    print(f"Verified main CI run {ci['id']} for {sha}")


def check_set(images: list[str], digests: dict[str, str]) -> None:
    if not images or sorted(images) != sorted(digests):
        raise ValueError("The scanned image set differs from the release matrix")
    for name, digest in digests.items():
        if not re.fullmatch("[a-z][a-z0-9-]*", name) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise ValueError(f"Invalid image or digest for {name}")


def overlay(config: dict, prefix: str, version: str, digests: dict[str, str]) -> dict:
    services = {}
    found = set()
    for service, spec in config["services"].items():
        ref = spec["image"]
        if ref.startswith(prefix + "/"):
            name, tag = ref[len(prefix) + 1:].split(":")
            if name not in digests or tag != version:
                raise ValueError(f"Unexpected Compose image for {service}")
            found.add(name)
            services[service] = {"image": f"{prefix}/{name}@{digests[name]}"}
    if found != set(digests):
        raise ValueError("Missing candidate service in Compose")
    return {"services": services}


def inspect(ref: str) -> str:
    result = run("docker", "buildx", "imagetools", "inspect", ref)
    match = re.search(r"^Digest:\s+(sha256:[a-f0-9]{64})\s*$", result, re.MULTILINE)
    if not match:
        raise ValueError(f"Missing registry digest for {ref}")
    return match[1]


def promote(prefix: str, version: str, digests: dict[str, str]) -> None:
    # Finish and verify the entire versioned set before moving any floating alias.
    for tag in (version, "latest"):
        for name, digest in sorted(digests.items()):
            image = f"{prefix}/{name}"
            ref = f"{image}:{tag}"
            run("docker", "buildx", "imagetools", "create", "--tag", ref, f"{image}@{digest}")
            if inspect(ref) != digest:
                raise ValueError(f"Unexpected digest after publishing {ref}")
            print(f"Verified {ref} = {digest}", flush=True)


def check_published(images, digests):
    check_set(images, digests)
    if set(images) != {"backend", "frontend", "connector-core", "connector-dnstwist"}:
        raise ValueError("Incomplete release matrix")
    if digests != json.loads(os.environ["PUBLISHED_DIGESTS"]) or len(set(digests.values())) != len(images):
        raise ValueError("Digest set differs from the verified candidates")


def main(task: str) -> None:
    if task == "ci":
        require_ci(run("git", "rev-parse", "HEAD"))
        return
    prefix = os.environ["OPENDRP_IMAGE_PREFIX"]
    version = os.environ["OPENDRP_VERSION"]
    images = os.environ["RELEASE_IMAGES"].split()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Invalid version for promotion")
    if task == "prepare":
        files = Path("digests").glob("*.digest")
        digests = {p.stem: p.read_text().strip() for p in files}
        check_published(images, digests)
        config = json.loads(run("docker", "compose", "--profile", "*", "config", "--format", "json"))
        data = overlay(config, prefix, version, digests)
        Path("scanned.json").write_text(json.dumps(data))
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as out:
            print("digests=" + json.dumps(digests, sort_keys=True), file=out)
    elif task == "promote":
        digests = json.loads(os.environ["SCANNED_DIGESTS"])
        check_published(images, digests)
        promote(prefix, version, digests)
    else:
        raise ValueError("Unknown release operation")


if __name__ == "__main__":
    main(sys.argv[1])
