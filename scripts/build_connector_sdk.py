"""Export the SDK wheel, lock and portable tests from an explicit build context."""

import argparse
import hashlib
import shutil
import subprocess
import tempfile
import tomllib
import zipfile
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "connectors/base"
MODULES = ("__init__", "base", "contract", "network", "provider")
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
COPY test_contract.py /out/test_contract.py
RUN --network=none pip install --no-index --no-deps /out/*.whl && pip check && python -B -m unittest discover -s /out
FROM scratch
COPY --from=verify /out/ /
"""


def build(dest: Path):
    version = tomllib.loads((SOURCE / "pyproject.toml").read_text("utf8"))["project"]["version"]
    wheel = f"opendrp_connector_sdk-{version}-py3-none-any.whl"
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
        shutil.copyfile(SOURCE / "requirements.txt", stage / "requirements.txt")
        shutil.copyfile(SOURCE / "tests/test_contract.py", stage / "test_contract.py")
        (stage / "Dockerfile").write_text(BUILD, encoding="utf8", newline="\n")
        subprocess.run(["docker", "buildx", "build", "--output", f"type=local,dest={dest.resolve()}", tmp], check=True)
    names = sorted(p.name for p in dest.iterdir())
    if set(names) != {wheel, "requirements.txt", "test_contract.py"}:
        raise ValueError("Unexpected contents in SDK kit")
    with zipfile.ZipFile(dest / wheel) as z:
        expected = {f"opendrp_connector/{name}.py" for name in MODULES}
        expected.update(f"opendrp_connector_sdk-{version}.dist-info/{name}"
                        for name in ("METADATA", "RECORD", "WHEEL", "top_level.txt"))
        if sorted(z.namelist()) != sorted(expected) or z.testzip():
            raise ValueError("Unexpected wheel content")
    (dest / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256((dest / name).read_bytes()).hexdigest()}  {name}\n" for name in names
    ), encoding="ascii", newline="\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(parser.parse_args().output)
