"""Contract gate: every ConnectorBase subclass must implement ``run_scan``.

``ConnectorBase._execute_job`` dispatches work exclusively to
``await self.run_scan(work) -> tuple[list[dict], dict]``. A connector that
accidentally implements a differently named hook (such as ``execute_job``)
will pass unit tests that invoke that method directly, yet fail at runtime
with ``NotImplementedError`` on its first real job.
"""

from __future__ import annotations

import ast
from pathlib import Path

_CONNECTORS_DIR = Path(__file__).resolve().parents[2] / "connectors"


def _connector_base_subclasses(source: Path) -> list[ast.ClassDef]:
    tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    subclasses: list[ast.ClassDef] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        for base in node.bases:
            if isinstance(base, ast.Name) and base.id == "ConnectorBase":
                subclasses.append(node)
            elif isinstance(base, ast.Attribute) and base.attr == "ConnectorBase":
                subclasses.append(node)
    return subclasses


def test_every_connector_subclass_implements_run_scan() -> None:
    mains = sorted(_CONNECTORS_DIR.glob("*/*.py"))
    assert mains, "expected connector entrypoints under connectors/*/main.py"

    violations: list[str] = []
    checked = set()
    for main_py in mains:
        rel = main_py.relative_to(_CONNECTORS_DIR.parent).as_posix()
        for cls in _connector_base_subclasses(main_py):
            checked.add(rel)
            async_methods = {
                node.name
                for node in cls.body
                if isinstance(node, ast.AsyncFunctionDef)
            }
            if "run_scan" not in async_methods:
                violations.append(f"{rel}:{cls.name} does not implement async def run_scan")
            if "execute_job" in async_methods:
                violations.append(
                    f"{rel}:{cls.name} defines execute_job instead of/alongside run_scan"
                )

    assert {"connectors/dnstwist/main.py", "connectors/dns_security/dns_common.py"} <= checked
    assert violations == [], "ConnectorBase contract violations:\n" + "\n".join(violations)
