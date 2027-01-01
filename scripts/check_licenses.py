#!/usr/bin/env python3
"""Verify source notices offline, including in a source archive without Git.

python scripts/check_licenses.py --source
python scripts/check_licenses.py --source --write
python scripts/check_licenses.py --source --render frontend

Only --write updates the tracked notice. Render emits UTF-8 Markdown on stdout.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = "licenses/third-party.json"
NOTICES = "THIRD_PARTY_NOTICES.md"
CC_BY = "https://creativecommons.org/licenses/by/4.0/"
UI = "frontend/src/components/ui/"

# An independent minimum lets us detect a dropped credit even if the notice
# was regenerated after deleting a registry entry. No directory glob can
# safely assign the same licence to neighbouring first-party components.
REQUIRED = {
    "shadcn-ui": {
        UI + name + ".tsx" for name in (
            "avatar badge button card dialog dropdown-menu form input label select "
            "separator skeleton switch table tabs textarea toast toaster tooltip"
        ).split()
    } | {UI + "use-toast.ts"},
    "react-hot-toast": {UI + "use-toast.ts"},
    "heroicons": {
        "frontend/src/components/Auth/RequireAuth.tsx",
        "frontend/src/components/ErrorBoundary.tsx",
    },
    "alembic-template": {
        "backend/alembic/script.py.mako",
        "backend/alembic/versions/0001_initial_schema.py",
        "backend/alembic/versions/0002_connector_addon.py",
        "backend/alembic/versions/0003_installation_license.py",
        "backend/alembic/versions/0004_report_branding.py",
        "backend/alembic/versions/0005_access_management.py",
        "backend/alembic/versions/0006_report_archive.py",
        "backend/alembic/versions/0007_delegation.py",
        "backend/alembic/versions/0008_access_reviews.py",
        "backend/alembic/versions/0009_external_identity.py",
        "backend/alembic/versions/0010_session_policies.py",
        "backend/alembic/versions/0011_scim_provisioning.py",
        "backend/alembic/versions/0012_audit_evidence.py",
        "backend/alembic/versions/0013_operations.py",
        "backend/alembic/versions/0014_mssp_foundation.py",
        "backend/alembic/versions/0015_customer_experience.py",
    },
    "contributor-covenant": {"CODE_OF_CONDUCT.md"},
}
FIELDS = {
    "id", "name", "kind", "source", "revision", "upstream", "paths", "license",
    "holder", "license_url", "text", "sha256", "targets", "changes", "action",
}


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"{result.get('id', REGISTRY)}: duplicate key {key}")
        result[key] = value
    return result


def relative(name: str) -> bool:
    return all(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", part)
               and not part.endswith(".") for part in name.split("/"))


def local(name: str) -> Path:
    if not relative(name):
        raise ValueError(f"unsafe path {name!r}")
    path = ROOT / name
    if not path.resolve().is_relative_to(ROOT) or path.is_symlink():
        raise ValueError(f"path escapes its directory or is a link: {name}")
    if not path.is_file():
        raise ValueError(f"missing file {name}")
    return path


def validate(item: dict) -> str:
    key = item["id"]
    covenant = key == "contributor-covenant"
    fields = FIELDS | ({"legalcode"} if covenant else set())
    if set(item) != fields:
        raise ValueError(f"unexpected or missing fields: {sorted(set(item) ^ fields)}")
    for field in fields - {"paths", "targets"}:
        value = item[field]
        if not isinstance(value, str) or not value.strip() or not value.isprintable():
            raise ValueError(f"invalid {field}")
    for field in ("paths", "targets"):
        values = item[field]
        if (not isinstance(values, list) or not values
                or not all(isinstance(v, str) for v in values)
                or len(set(values)) != len(values)):
            raise ValueError(f"empty, invalid or duplicate {field}")

    paths = set(item["paths"])
    if paths != REQUIRED[key]:
        raise ValueError(f"incorrect coverage: {sorted(paths ^ REQUIRED[key])}")
    for path in paths:
        local(path)
    targets = {"source"} | {p.split("/")[0] for p in paths if "/" in p}
    if set(item["targets"]) != targets:
        raise ValueError(f"expected targets {sorted(targets)}")
    kind = {"heroicons": "asset", "alembic-template": "template",
            "contributor-covenant": "document"}.get(key, "source")
    if item["kind"] != kind:
        raise ValueError(f"expected {kind} material")
    if item["license"] != ("CC-BY-4.0" if covenant else "MIT"):
        raise ValueError("unexpected licence")
    if not re.fullmatch(r"https://github\.com/[\w-]+/[\w-][\w.-]*", item["source"]):
        raise ValueError("invalid source URL")
    if not re.fullmatch(r"[0-9a-f]{40}", item["revision"]) or not relative(item["upstream"]):
        raise ValueError("expected a pinned revision and relative upstream path")
    base = f"{item['source']}/blob/{item['revision']}/"
    if item["license_url"] not in {base + "LICENSE", base + "LICENSE.md"}:
        raise ValueError("licence link does not match the pinned source")
    if covenant:
        credit = local("CODE_OF_CONDUCT.md").read_text(encoding="utf-8")
        required = ("adapted from", "Contributor Covenant", "version 2.1", CC_BY,
                    "https://www.contributor-covenant.org/version/2/1/code_of_conduct.html",
                    "Coraline Ada Ehmke", "Mozilla", f"({item['text']})")
        if item["legalcode"] != CC_BY + "legalcode.txt" or any(x not in credit for x in required):
            raise ValueError("missing attribution, adaptation note or licence link")

    name = item["text"]
    if not re.fullmatch(r"licenses/texts/[a-z0-9.-]+\.txt", name):
        raise ValueError(f"invalid text path {name!r}")
    path = local(name)
    if path.resolve().parent != ROOT / "licenses/texts":
        raise ValueError(f"text outside licenses/texts: {name}")
    data = path.read_bytes()
    if not data.strip() or hashlib.sha256(data).hexdigest() != item["sha256"]:
        raise ValueError(f"empty text or SHA-256 mismatch for {name}")
    text = data.decode("utf-8")
    if not covenant and item["holder"] not in text.splitlines():
        raise ValueError(f"missing copyright notice in {name}")
    if covenant and item["holder"] not in credit:
        raise ValueError("credit differs from the adapted document")
    return text


def load_components() -> list[tuple[dict, str]]:
    data = json.loads(local(REGISTRY).read_bytes(), object_pairs_hook=unique_keys)
    if (not isinstance(data, dict) or set(data) != {"schema_version", "scope", "components"}
            or data["schema_version"] != 1 or data["scope"] != "source"
            or not isinstance(data["components"], list)):
        raise ValueError(f"{REGISTRY}: expected source schema version 1")
    seen = set()
    entries = []
    for item in data["components"]:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise ValueError(f"{REGISTRY}: missing component id")
        key = item["id"]
        if key in seen:
            raise ValueError(f"{key}: duplicate component id")
        seen.add(key)
        if key not in REQUIRED:
            raise ValueError(f"{key}: unknown component")
        try:
            entries.append((item, validate(item)))
        except (ValueError, OSError, RuntimeError) as exc:
            raise ValueError(f"{key}: {exc}") from exc
    missing = REQUIRED.keys() - seen
    if missing:
        raise ValueError(f"missing required components: {sorted(missing)}")
    return entries


def render(entries: list[tuple[dict, str]], target: str) -> bytes:
    lines = [
        "# Third-party source notices", "",
        "<!-- Generated by scripts/check_licenses.py from licenses/third-party.json. -->", "",
        "These notices cover third-party material in the listed files, including",
        "compiled copies. Each licence applies to the corresponding material.",
        "The scope excludes package, bundled library and operating system inventories.", "",
    ]
    selected = [(item, body) for item, body in entries if target in item["targets"]]
    for item, _ in selected:
        view = "tree" if item["kind"] == "source" else "blob"
        lines.extend([
            f"## {item['name']}", "",
            item["holder"], "",
            f"[{item['license']}]({item['license_url']}) · "
            f"[Source]({item['source']}/{view}/{item['revision']}/{item['upstream']})", "",
            item["changes"], "", item["action"], "",
        ])
        if "legalcode" in item:
            lines.extend([f"[Creative Commons Attribution 4.0 International]({CC_BY})", ""])
        lines.extend(f"- `{path}`" for path in item["paths"])
        lines.append("")
    lines.extend(["## Licence texts", ""])
    for item, body in selected:
        # join adds one line feed before the closing fence. Keep any others
        # in the upstream text so its exact bytes can be recovered offline.
        lines.extend([f"### {item['name']} ({item['license']})", "",
                      "~~~text", body.removesuffix("\n"), "~~~", ""])
    return "\n".join(lines).encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="regenerate the source notice")
    mode.add_argument("--render", choices=("source", "frontend", "backend"))
    args = parser.parse_args()
    try:
        entries = load_components()
        expected = render(entries, "source")
        output = ROOT / NOTICES
        if args.write:
            if output.is_symlink():
                raise ValueError(f"{NOTICES}: refusing to write through a link")
            output.write_bytes(expected)
        elif local(NOTICES).read_bytes() != expected:
            raise ValueError(f"{NOTICES} is stale. Run python scripts/check_licenses.py --source --write")
        if args.render:
            sys.stdout.buffer.write(render(entries, args.render))
        else:
            print(f"Verified {len(entries)} source notices.")
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Source notices: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
