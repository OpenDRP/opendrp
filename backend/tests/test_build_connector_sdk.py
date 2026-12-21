"""Exercise the release gate without a Docker daemon or a package index."""

import base64
import hashlib
import importlib.util
import shutil
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("build_connector_sdk", ROOT / "scripts/build_connector_sdk.py")
sdk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sdk)

VERSION = "0.12.0"
INFO = f"opendrp_connector_sdk-{VERSION}.dist-info"
LICENCE = f"{INFO}/licenses/LICENSE"
METADATA = f"{INFO}/METADATA"
RECORD = f"{INFO}/RECORD"


@pytest.fixture
def members():
    files = {
        f"opendrp_connector/{name}.py": (sdk.SOURCE / "opendrp_connector" / f"{name}.py").read_bytes()
        for name in ("__init__", "base", "contract", "network", "provider")
    }
    files[LICENCE] = (ROOT / "LICENSE").read_bytes()
    files[METADATA] = (
        b"Metadata-Version: 2.4\nName: opendrp-connector-sdk\nVersion: 0.12.0\n"
        b"License-Expression: Elastic-2.0\nLicense-File: LICENSE\n"
    )
    files[f"{INFO}/top_level.txt"] = b"opendrp_connector\n"
    files[f"{INFO}/WHEEL"] = b"Wheel-Version: 1.0\nTag: py3-none-any\n"
    return files


def wheel(tmp_path, members, damage=None):
    # Regenerate hashes after a metadata mutation so the metadata check
    # must catch it even when the replacement RECORD is consistent.
    lines = []
    for name, data in members.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        lines.append(f"{name},sha256={digest},{len(data)}\n")
    lines.append(f"{RECORD},,\n")
    if damage:
        damage(lines)
    path = tmp_path / sdk.wheel_name(VERSION)
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
        z.writestr(RECORD, "".join(lines))
    return path


def test_complete_kit_and_missing_license(tmp_path, members):
    wheel(tmp_path, members)
    for name, source in sdk.KIT_FILES.items():
        shutil.copyfile(source, tmp_path / name)
    sdk.verify_kit(tmp_path, VERSION, write_sums=True)
    sdk.verify_kit(tmp_path, VERSION)
    sums = tmp_path / "SHA256SUMS"
    assert {line.split()[1] for line in sums.read_text().splitlines()} == {
        sdk.wheel_name(VERSION), "LICENSE", "requirements.txt", "test_contract.py",
    }
    license_path = tmp_path / "LICENSE"
    original = license_path.read_bytes()
    license_path.write_bytes(b"wrong license")
    sums.write_bytes(sums.read_bytes().replace(
        hashlib.sha256(original).hexdigest().encode(),
        hashlib.sha256(license_path.read_bytes()).hexdigest().encode(),
    ))
    with pytest.raises(ValueError, match="source: LICENSE"):
        sdk.verify_kit(tmp_path, VERSION)
    license_path.write_bytes(original)
    sums.write_bytes(b"")
    with pytest.raises(ValueError, match="SHA256SUMS"):
        sdk.verify_kit(tmp_path, VERSION)
    (tmp_path / "LICENSE").unlink()
    with pytest.raises(ValueError, match="contents"):
        sdk.verify_kit(tmp_path, VERSION)


@pytest.mark.parametrize("change", [
    lambda m: m.pop(LICENCE),
    lambda m: m.update({LICENCE: b"changed"}),
    lambda m: m.update({"opendrp_connector/extra.py": b""}),
    lambda m: m.update({"other.dist-info/METADATA": m[METADATA]}),
])
def test_wheel_boundary(tmp_path, members, change):
    change(members)
    with pytest.raises(ValueError):
        sdk.verify_wheel(wheel(tmp_path, members), VERSION)


@pytest.mark.parametrize("old,new", [
    (b"2.4", b"2.3"),
    (b"opendrp-connector-sdk", b"other"),
    (b"0.12.0", b"0.11.1"),
    (b"Elastic-2.0", b"MIT"),
    (b"LICENSE", b"README"),
    (b"Elastic-2.0", b"Elastic-2.0\nLicense-Expression: MIT"),
])
def test_wheel_metadata(tmp_path, members, old, new):
    members[METADATA] = members[METADATA].replace(old, new)
    with pytest.raises(ValueError, match="Metadata-Version|Invalid wheel"):
        sdk.verify_wheel(wheel(tmp_path, members), VERSION)


@pytest.mark.parametrize("damage", [
    lambda rows: rows.pop(0),
    lambda rows: rows.append(rows[0]),
    lambda rows: rows.pop(),
    lambda rows: rows.__setitem__(0, rows[0].replace("sha256=", "sha256=X")),
    lambda rows: rows.__setitem__(0, rows[0].rsplit(",", 1)[0] + ",0\n"),
    lambda rows: rows.__setitem__(-1, f"{RECORD},,1\n"),
])
def test_record_integrity(tmp_path, members, damage):
    with pytest.raises(ValueError, match="RECORD"):
        sdk.verify_wheel(wheel(tmp_path, members, damage), VERSION)
