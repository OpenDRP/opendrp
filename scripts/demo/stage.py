"""Stage only the verified Compose inputs and the matching demo verifier."""
from pathlib import Path
import re
import shutil
import subprocess
import sys

from scripts.release_set import inspect

PREFIX = "ghcr.io/opendrp/opendrp"
SHOWCASE_0110_COMMIT = "6b43babcce5e85cec881af2fa341ea14478d10c9"


def stage(version: str, *, candidate: bool) -> None:
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Invalid demo version")
    version_file = Path("backend/app/__init__.py")
    if f'__version__ = "{version}"' not in version_file.read_text(encoding="utf8").splitlines():
        raise ValueError("Source revision does not match requested demo version")
    target = Path("staged")
    target.mkdir()
    scripts = Path(__file__).resolve().parent
    for name in ("verify.py", "deploy.sh", "showcase.yml"):
        shutil.copyfile(scripts / name, target / name)
    shutil.copyfile("docker-compose.demo.yml", target / "docker-compose.demo.yml")
    compose = Path("docker-compose.yml").read_text(encoding="utf8")
    for name, uses in (("frontend", 1), ("backend", 3)):
        original = "${OPENDRP_IMAGE_PREFIX:-" + PREFIX + "}/" + name + ":${OPENDRP_VERSION:-latest}"
        if compose.count(original) != uses:
            raise ValueError(f"Unexpected {name} image references")
        if candidate:
            image = f"localhost/opendrp-ci/{name}:{version}"
        else:
            digest = inspect(f"{PREFIX}/{name}:{version}")
            image = f"{PREFIX}/{name}@{digest}"
        compose = compose.replace(original, image)
    (target / "docker-compose.yml").write_text(compose, encoding="utf8")
    if version == "0.11.0" and not candidate:
        # Freeze the original, reviewed guest privacy overlay and seed together.
        if version_file.read_bytes() != subprocess.check_output(
            ["git", "-C", str(scripts), "show", f"{SHOWCASE_0110_COMMIT}:backend/app/__init__.py"]
        ):
            raise ValueError("The v0.11.0 demo overlay version does not match")
        for path in ("scripts/demo/showcase.yml", "backend/scripts/seed_showcase.py",
                     "backend/app/api/v1/routers/auth.py", "backend/app/api/v1/routers/auth_common.py",
                     "backend/app/api/v1/routers/auth_sessions.py"):
            (target / Path(path).name).write_bytes(subprocess.check_output(
                ["git", "-C", str(scripts), "show", f"{SHOWCASE_0110_COMMIT}:{path}"]
            ))
    else:
        shutil.copyfile("backend/scripts/showcase_contract.py", target / "showcase_contract.py")


if __name__ == "__main__":
    stage(sys.argv[1], candidate=sys.argv[2:] == ["--candidate"])
