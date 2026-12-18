"""Tests for the unified zero-key SMB connector host (connectors/core/main.py)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
SDK_ROOT = REPO_ROOT / "connectors" / "base"
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

_CORE_SPEC = importlib.util.spec_from_file_location(
    "opendrp_connector_core_main",
    REPO_ROOT / "connectors" / "core" / "main.py",
)
assert _CORE_SPEC is not None and _CORE_SPEC.loader is not None
core_main = importlib.util.module_from_spec(_CORE_SPEC)
sys.modules[_CORE_SPEC.name] = core_main
_CORE_SPEC.loader.exec_module(core_main)


def test_core_workers_cover_only_builtins() -> None:
    names = [spec.name for spec in core_main.CORE_WORKERS]
    assert names == [
        "dns-rdap",
        "dns-resolver",
        "dns-tlsprobe",
    ]


def test_build_worker_env_isolates_tokens_per_worker() -> None:
    base_env = {
        "CORE_URL": "http://backend:8000",
        "CONNECTOR_TOKEN_DNS_RESOLVER": "tok-dns",
        "CONNECTOR_TOKEN_DNS_RDAP": "tok-rdap",
        "DNS_NAMESERVERS": "127.0.0.1",
    }
    spec = core_main.CORE_WORKERS[1]
    worker_env = core_main.build_worker_env(spec, base_env)
    assert worker_env["CONNECTOR_TOKEN"] == "tok-dns"
    assert worker_env["CONNECTOR_NAME"] == "dns-resolver"
    assert worker_env["CONNECTOR_TYPE"] == "dns"
    assert worker_env["CONNECTOR_JOB_TYPE"] == "dns.resolver"
    assert "CONNECTOR_TOKEN_DNS_RDAP" not in worker_env
    assert "CONNECTOR_TOKEN_DNS_RESOLVER" not in worker_env
    assert worker_env["DNS_NAMESERVERS"] == "127.0.0.1"


def test_instantiate_workers_skips_missing_tokens_and_loads_configured(monkeypatch) -> None:
    created: list[dict[str, str]] = []

    class _DummyWorker:
        def __init__(self, env=None):
            self.env = env
            self.name = env["CONNECTOR_NAME"]
            created.append(env)

    monkeypatch.setattr(core_main, "_load_worker_class", lambda _spec: _DummyWorker)

    workers = core_main.instantiate_workers(
        {
            "CORE_URL": "http://backend:8000",
            "CONNECTOR_TOKEN_DNS_RESOLVER": "tok-dns",
            "CONNECTOR_TOKEN_DNS_RDAP": "   ",
            "CONNECTOR_TOKEN_DNS_TLSPROBE": "tok-tls",
        }
    )
    assert [w.name for w in workers] == ["dns-resolver", "dns-tlsprobe"]
    assert [c["CONNECTOR_TOKEN"] for c in created] == ["tok-dns", "tok-tls"]

def test_core_image_imports_without_external_workers(tmp_path: Path):
    """Exercise the Python files copied into the image without optional packages."""
    dockerfile = REPO_ROOT / "connectors/core/Dockerfile"
    for line in dockerfile.read_text(encoding="utf-8").splitlines():
        if line.startswith("COPY ") and line.endswith(".py"):
            _, source, destination = line.split()
            shutil.copyfile(REPO_ROOT / source, tmp_path / Path(destination).name)
    assert {f.name for f in tmp_path.iterdir()} == {
        "main.py", "dns_common.py", "dns_security_worker.py", "tls_probe.py",
    }
    subprocess.run(
        [sys.executable, "-I", "-B", "-c", """
import sys
sys.path[:0] = sys.argv[1:]
def offline(event, args):
    if event in {"socket.getaddrinfo", "socket.connect"}:
        raise AssertionError("unexpected connection")
sys.addaudithook(offline)
import main
workers = main.instantiate_workers({
    "CONNECTOR_TOKEN_DNS_RESOLVER": "fixture",
    "CONNECTOR_TOKEN_DNS_TLSPROBE": "fixture",
})
assert len(workers) == 2
assert all(w.readiness_capabilities() == ["hostname"] for w in workers)
""", str(tmp_path), str(SDK_ROOT)],
        check=True,
        timeout=30,
    )
