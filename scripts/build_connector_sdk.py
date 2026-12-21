"""Export the SDK wheel, lock and portable tests from an explicit build context."""

import argparse
import base64
import csv
import hashlib
import io
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from email import policy
from email.parser import BytesParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "connectors/base"
MODULES = ("__init__", "base", "contract", "network", "provider")
KIT_FILES = {
    "LICENSE": SOURCE / "LICENSE",
    "requirements.txt": SOURCE / "requirements.txt",
    "test_contract.py": SOURCE / "tests/test_contract.py",
}
BUILD = """FROM python:3.12-slim AS build
COPY requirements.txt /requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /requirements.txt
COPY src/ /src/
ENV SOURCE_DATE_EPOCH=1704067200
RUN pip wheel --no-cache-dir --no-index --no-deps --no-build-isolation -w /out /src
FROM python:3.12-slim AS verify
COPY requirements.txt /out/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /out/requirements.txt
COPY --from=build /out/ /out/
COPY src/LICENSE /out/LICENSE
COPY test_contract.py /out/test_contract.py
RUN --network=none pip install --no-index --no-deps /out/@WHEEL@ && pip check && python -B -m unittest discover -s /out
FROM scratch
COPY --from=verify /out/ /
"""


def sdk_version() -> str:
    project = tomllib.loads((SOURCE / "pyproject.toml").read_text("utf8"))["project"]
    version = project["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+", version) or version == "0.11.1":
        raise ValueError("Expected a new SDK release version")
    if project["license"] != "Elastic-2.0" or project["license-files"] != ["LICENSE"]:
        raise ValueError("Unexpected SDK license declaration")
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/check_elv2.py"), str(SOURCE / "LICENSE")],
        check=True,
    )
    return version


def wheel_name(version: str) -> str:
    return f"opendrp_connector_sdk-{version}-py3-none-any.whl"


def verify_record(archive: zipfile.ZipFile, record: str) -> None:
    rows = csv.reader(io.StringIO(archive.read(record).decode("utf8"), newline=""), strict=True)
    remaining = set(archive.namelist())
    for row in rows:
        if len(row) != 3 or row[0] not in remaining:
            raise ValueError("Unexpected or duplicate RECORD entry")
        name, digest, size = row
        remaining.remove(name)
        if name == record:
            if digest or size:
                raise ValueError("RECORD must leave its own hash and size empty")
            continue
        data = archive.read(name)
        encoded = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
        if digest != "sha256=" + encoded.decode("ascii") or size != str(len(data)):
            raise ValueError(f"Invalid RECORD hash or size for {name}")
    if remaining:
        raise ValueError(f"Missing RECORD entries: {sorted(remaining)}")


def verify_wheel(path: Path, version: str) -> None:
    info = f"opendrp_connector_sdk-{version}.dist-info"
    modules = {f"opendrp_connector/{name}.py" for name in MODULES}
    expected = modules | {
        f"{info}/{name}" for name in ("METADATA", "RECORD", "WHEEL", "top_level.txt", "licenses/LICENSE")
    }
    with zipfile.ZipFile(path) as archive:
        if sorted(archive.namelist()) != sorted(expected) or archive.testzip():
            raise ValueError("Unexpected or damaged SDK wheel contents")
        metadata = BytesParser(policy=policy.strict).parsebytes(archive.read(f"{info}/METADATA"))
        revisions = metadata.get_all("Metadata-Version", [])
        if (len(revisions) != 1 or not re.fullmatch(r"[0-9]+\.[0-9]+", revisions[0])
                or tuple(map(int, revisions[0].split("."))) < (2, 4)):
            raise ValueError("Expected Metadata-Version >= 2.4")
        for field, value in {
            "Name": "opendrp-connector-sdk",
            "Version": version,
            "License-Expression": "Elastic-2.0",
            "License-File": "LICENSE",
        }.items():
            if metadata.get_all(field) != [value]:
                raise ValueError(f"Invalid wheel {field}")
        if "License" in metadata or archive.read(f"{info}/licenses/LICENSE") != (ROOT / "LICENSE").read_bytes():
            raise ValueError("Invalid wheel LICENSE")
        for module in modules:
            if archive.read(module) != (SOURCE / module).read_bytes():
                raise ValueError(f"Unexpected SDK source in {module}")
        verify_record(archive, f"{info}/RECORD")


def verify_kit(dest: Path, version: str, *, write_sums: bool = False) -> None:
    wheel = wheel_name(version)
    payload = {wheel, *KIT_FILES}
    expected = payload if write_sums else payload | {"SHA256SUMS"}
    entries = list(dest.iterdir())
    if ({p.name for p in entries} != expected
            or any(p.is_symlink() or not p.is_file() for p in entries)):
        raise ValueError("Unexpected contents in SDK kit")
    for name, source in KIT_FILES.items():
        if (dest / name).read_bytes() != source.read_bytes():
            raise ValueError(f"SDK kit differs from source: {name}")
    verify_wheel(dest / wheel, version)
    sums = "".join(
        f"{hashlib.sha256((dest / name).read_bytes()).hexdigest()}  {name}\n" for name in sorted(payload)
    ).encode("ascii")
    if write_sums:
        (dest / "SHA256SUMS").write_bytes(sums)
    elif (dest / "SHA256SUMS").read_bytes() != sums:
        raise ValueError("SDK SHA256SUMS differs from the verified kit")


def build(dest: Path) -> None:
    version = sdk_version()
    dest.mkdir(exist_ok=True, parents=True)
    if any(dest.iterdir()):
        raise ValueError("SDK output directory must be empty")
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        package = stage / "src/opendrp_connector"
        package.mkdir(parents=True)
        for name in MODULES:
            shutil.copyfile(SOURCE / "opendrp_connector" / f"{name}.py", package / f"{name}.py")
        shutil.copyfile(SOURCE / "pyproject.toml", stage / "src/pyproject.toml")
        shutil.copyfile(SOURCE / "LICENSE", stage / "src/LICENSE")
        shutil.copyfile(SOURCE / "requirements.txt", stage / "requirements.txt")
        shutil.copyfile(SOURCE / "tests/test_contract.py", stage / "test_contract.py")
        dockerfile = BUILD.replace("@WHEEL@", wheel_name(version))
        (stage / "Dockerfile").write_text(dockerfile, encoding="utf8", newline="\n")
        subprocess.run(["docker", "buildx", "build", "--output", f"type=local,dest={dest.resolve()}", tmp], check=True)
    verify_kit(dest, version, write_sums=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--verify", action="store_true", help="check a complete kit without building")
    args = parser.parse_args()
    if args.verify:
        verify_kit(args.output, sdk_version())
    else:
        build(args.output)
