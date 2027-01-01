"""There is no compatibility surface, and a gate that keeps it that way.

0.1.0 is the first release, so nothing in this repository has to understand an
earlier version of itself: no second wire format, no tolerated old field, no
revision that only exists to migrate a database that was created by a build
nobody has. Compatibility branches are not free even when they are correct — each
one doubles the set of states the platform can be in, and the second state is the
one no test exercises.

Every assertion here is a property someone could remove deliberately and forget
the consequence of, which is why they live in a test rather than in a comment.
Two kinds are checked:

* **Vocabulary.** A comment that says "kept for compatibility" is how the next
  compatibility branch is justified, so the shipped code may not explain itself
  that way at all — name the mechanism instead.
* **Shape.** One baseline revision, no reference to a revision that no longer
  exists, and none of the machinery that was deleted under a name that could
  come back.

The tests and the changelog are deliberately out of scope: a test has to be able
to assert that a name is *gone*, and the changelog has to be able to say what was
removed.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]

#: Everything that ships: the image contents, the installer, and the Compose files.
_SHIPPED_TREES = (
    "backend/app",
    "backend/alembic/versions",
    "connectors",
    "frontend/src",
    "docker",
    "scripts",
)
_SHIPPED_FILES = (
    "setup.py",
    "Makefile",
    "docker-compose.yml",
    "docker-compose.dev.yml",
    "docker-compose.tls.yml",
)

#: Reading material an operator or a contributor follows.
_DOC_FILES = ("README.md", "CONTRIBUTING.md")
_DOC_TREES = ("docs",)

_TEXT_SUFFIXES = {".py", ".ts", ".tsx", ".sh", ".yml", ".yaml", ".sql", ".conf", ".json"}
_TEXT_NAMES = {"Makefile", "Dockerfile", ".env.example"}
_SKIP_DIRS = {"node_modules", "dist", "__pycache__", ".mypy_cache", ".ruff_cache", ".pytest_cache"}

_MISSING = [path for path in (*_SHIPPED_TREES, *_SHIPPED_FILES) if not (_ROOT / path).exists()]
if _MISSING:
    pytest.skip(
        f"not a repository checkout: {', '.join(_MISSING)} missing",
        allow_module_level=True,
    )

#: Language that exists to describe a previous version of this project. The list
#: is deliberately short and unambiguous: every entry here means "we are keeping
#: something alive for a state that no longer exists". Words that merely sound
#: similar are left out on purpose — "an older TLS version" and "a previously
#: generated report" are descriptions of the present, not promises to the past.
_COMPAT_VOCABULARY = (
    (r"\blegacy\b", "'legacy' describes a previous version a first release has none of"),
    (r"backwards?[\s-]?compat", "'backward compatible' promises a state that never shipped"),
    (r"back[\s-]?compat", "'back-compat' promises a state that never shipped"),
    (r"\bcompatib", "name the mechanism instead of citing compatibility"),
    (r"\bold\s+(?:format|column|field|name|version)\b", "there is no old format to accept"),
    (
        r"migrat\w*\s+from\s+(?:an?\s+)?(?:old|earlier|previous|legacy)",
        "there is nothing to migrate from",
    ),
    (
        r"\bpreviously\s+(?:named|called|stored|written|used)\b",
        "no earlier version shipped",
    ),
)

#: Names of the compatibility machinery that was deleted. In shipped code they
#: may not return under the same name; the message says what replaced each.
_REMOVED_NAMES = (
    (r"takedown_status", "the column is named 'status'"),
    (r"legacy_rows\b", "every audit row is signed; there is no unsigned prefix"),
    (r"fallback_job_type", "a job type is declared, never inferred"),
    (r"default_job_type_for\b", "a job type is declared, never inferred"),
    (r"send_alert_notification\b", "delivery goes through the alert queue"),
    (r"event_hooks\b", "ingestion hands findings to the alert queue"),
    (r"connector\.scan(?!\.)", "the shared job-type bucket was removed; each connector owns its type"),
    (r"/api/v1/hibp\b", "the API group is /api/v1/breaches"),
    (r"/hibp/(?:scan|breaches)\b", "the API group is /api/v1/breaches"),
    (r"\blimit\b\s*=\s*Query\(None", "page size is spelled 'size' only"),
)

#: A revision file name, as referenced by a document or a comment.
_REVISION_REFERENCE = re.compile(r"\b(0\d{3}_[a-z0-9_]+)\b")

_BASELINE = "0001_initial_schema"


def _iter_files(paths: tuple[str, ...]) -> list[Path]:
    """Every text file under these paths, skipping build and tool caches."""
    found: list[Path] = []
    for raw in paths:
        path = _ROOT / raw
        if path.is_file():
            found.append(path)
            continue
        for candidate in sorted(path.rglob("*")):
            if not candidate.is_file():
                continue
            if any(part in _SKIP_DIRS for part in candidate.parts):
                continue
            if candidate.suffix in _TEXT_SUFFIXES or candidate.name in _TEXT_NAMES:
                found.append(candidate)
    return found


def _lines(paths: tuple[str, ...]):
    for path in _iter_files(paths):
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):  # pragma: no cover - binary or unreadable
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            yield path, number, line


# ==============================================================================
# Vocabulary
# ==============================================================================
# "legacy" is the persisted name of a current access mode, not an old wire
# format. Only these reviewed exact lines use the term for that mechanism.
_EAM_MODE_LINES = frozenset((
    ('backend/app/services/session_policy_drafts.py', 'User.role == "admin", User.access_mode == AccessMode.LEGACY.value,'),
    ('backend/app/services/session_policy_drafts.py', 'query = query.where(User.access_mode == AccessMode.LEGACY.value, User.role == command.role)'),
    ('backend/app/services/session_policies.py', 'elif user.access_mode == AccessMode.LEGACY.value:'),
    ('backend/app/api/deps.py', 'elif getattr(user, "access_mode", None) == AccessMode.LEGACY.value:'),
    ('backend/app/api/v1/routers/auth_oidc.py', 'if (legacy_subject(user).mode is AccessMode.LEGACY and (settings.OIDC_GROUP_ROLE_MAP or "").strip()'),
    ('backend/app/services/access_sessions.py', 'or (mode is not AccessMode.MANAGED and (managed_only or mode is not AccessMode.LEGACY))):'),
    ('frontend/src/components/Access/LegacyConfirmation.test.tsx', 'profile: async () => ({subject:user.id, installation:"local", mode:"legacy", revision:1,'),
    ('frontend/src/components/Access/LegacyConfirmation.tsx', 'const enabled = access.kind === "ready" && access.profile.mode === "legacy";'),
    ('backend/app/services/access_portal.py', 'admin = user.access_mode == "legacy" and user.role == UserRole.admin'),
    ('backend/app/services/access_portal.py', 'if result.mode is AccessMode.LEGACY or not await _entitled(service):'),
    ('backend/app/services/access_portal.py', '.where(User.access_mode == "legacy", User.is_active.is_(True)).order_by(User.id))'),
    ('backend/app/services/access_reports.py', 'admin = (legacy_subject(user).mode is AccessMode.LEGACY and user.role == UserRole.admin)'),
    ('frontend/src/components/Access/AccessExperience.test.tsx', 'const {port}=fixture({...scope,subject:admin.id,mode:"legacy",administrator:true});'),
    ('frontend/src/components/Access/AccessExperience.test.tsx', 'let current={...scope,subject:admin.id,mode:"legacy" as const,administrator:true};'),
    ('frontend/src/components/Access/AccessExperience.test.tsx', 'const starting = {...scope,subject:admin.id,mode:"legacy" as const,administrator:true};'),
    ('frontend/src/components/Access/RestrictedReports.tsx', 'const admin=profile.mode==="legacy" && profile.administrator;'),
    ('frontend/src/components/Layout/AppLayout.tsx', '...(access.kind === "ready" && access.profile.administrator && access.profile.mode === "legacy" ? [{ to: "/access-management", label: "Access management", icon: Users, adminOnly: true }] : []),'),
    ('frontend/src/lib/accessHttp.ts', 'if (!["managed", "legacy"].includes(p.mode) || !Number.isSafeInteger(p.revision) ||'),
    ('frontend/src/pages/AccessManagementPage.tsx', 'if (!access.profile.administrator || access.profile.mode !== "legacy") return <p role="alert">Access denied.</p>;'),
    ('frontend/src/pages/OnboardingPage.tsx', 'const legacySetup = access.kind === "inactive" || (access.kind === "ready" && access.profile.mode === "legacy");'),
    ('frontend/src/pages/ReportsPage.tsx', 'const canSeeRestricted = access.kind === "ready" && access.profile.administrator && access.profile.mode === "legacy";'),
    ('frontend/src/types/access.ts', 'mode: "legacy" | "managed";'),
    ('backend/app/api/deps.py', '_guard.__access_policy__ = "legacy"  # type: ignore[attr-defined]'),
    ('backend/app/api/deps.py', 'require_admin.__access_policy__ = "legacy"  # type: ignore[attr-defined]'),
    ('backend/app/core/access.py', 'LEGACY = "legacy"'),
    ('backend/app/core/access.py', 'No legacy endpoint accepts a managed or unknown mode. The service marker'),
    ('backend/app/core/access.py', 'return Subject(principal.id, SubjectKind.SERVICE, AccessMode.LEGACY, role_name(principal.role))'),
    ('backend/app/core/access.py', '"""Operation gate for legacy handlers, with no managed-mode fallback."""'),
    ('backend/app/core/access.py', 'if subject.mode is not AccessMode.LEGACY:'),
    ('backend/app/services/access_mutations.py', 'if not target.is_active or legacy_subject(target).mode is not AccessMode.LEGACY:'),
    ('backend/app/models/user.py', 'CheckConstraint("access_mode IN (\'legacy\', \'managed\')", name="ck_users_access_mode"),'),
    ('backend/app/models/user.py', 'access_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="legacy", server_default="legacy")'),
    ('backend/app/services/admin_invariants.py', 'User.role == "admin", User.is_active.is_(True), User.access_mode == "legacy"'),
    ('backend/app/services/admin_invariants.py', 'and target.access_mode == "legacy"'),
    ('backend/app/services/admin_invariants.py', 'and (resulting_role != "admin" or not resulting_active or resulting_mode != "legacy")'),
    ('backend/app/services/admin_invariants.py', 'User.role == "admin", User.is_active.is_(True), User.access_mode == "legacy",'),
    ('backend/alembic/versions/0005_access_management.py', 'Existing users retain their original role and legacy access mode. The'),
    ('backend/alembic/versions/0005_access_management.py', 'op.add_column("users", sa.Column("access_mode", sa.String(16), server_default="legacy", nullable=False))'),
    ('backend/alembic/versions/0005_access_management.py', 'op.create_check_constraint("ck_users_access_mode", "users", "access_mode IN (\'legacy\', \'managed\')")'),
    ('backend/alembic/versions/0005_access_management.py', '"SELECT count(*) FROM users WHERE access_mode <> \'legacy\' OR access_version <> 1"'),
    ('scripts/migrate_v010.py', 'and sql(cid, "select count(*) from users where access_mode <> \'legacy\' or access_version <> 1 or local_recovery_ready") == "0",'),
    ('scripts/migrate_v010.py', '"Expected disabled access management with legacy accounts",'),
    ('docs/db.sql', "access_mode character varying(16) DEFAULT 'legacy'::character varying NOT NULL,"),
    ('docs/db.sql', "CONSTRAINT ck_users_access_mode CHECK (((access_mode)::text = ANY ((ARRAY['legacy'::character varying, 'managed'::character varying])::text[]))),"),
))


def _is_current_eam_mode(pattern: str, path: Path, line: str) -> bool:
    return pattern == r"\blegacy\b" and (path.relative_to(_ROOT).as_posix(), line.strip()) in _EAM_MODE_LINES


def test_current_mode_vocabulary_exception_is_exact():
    for name, line in _EAM_MODE_LINES:
        path = _ROOT / name
        assert line in {value.strip() for value in path.read_text(encoding="utf-8").splitlines()}
        assert _is_current_eam_mode(r"\blegacy\b", path, line)
        assert not _is_current_eam_mode(r"\bcompatib", path, line)
        assert not _is_current_eam_mode(r"\blegacy\b", path, line + " and legacy fallback")
    assert not _is_current_eam_mode(r"\blegacy\b", _ROOT / "setup.py", "legacy")


def test_shipped_code_does_not_explain_itself_as_compatibility() -> None:
    """A "kept for compatibility" comment is how the next branch gets written."""
    offences: list[str] = []
    for pattern, why in _COMPAT_VOCABULARY:
        matcher = re.compile(pattern, re.IGNORECASE)
        for path, number, line in _lines((*_SHIPPED_TREES, *_SHIPPED_FILES)):
            if matcher.search(line) and not _is_current_eam_mode(pattern, path, line):
                offences.append(f"{path.relative_to(_ROOT)}:{number}: {why}\n    {line.strip()}")

    assert not offences, "compatibility vocabulary in shipped code:\n" + "\n".join(offences)


def test_documentation_describes_one_version() -> None:
    """Operator-facing prose may not send a reader looking for an older state."""
    offences: list[str] = []
    for pattern, why in _COMPAT_VOCABULARY:
        matcher = re.compile(pattern, re.IGNORECASE)
        for path, number, line in _lines((*_DOC_FILES, *_DOC_TREES)):
            if matcher.search(line) and not _is_current_eam_mode(pattern, path, line):
                offences.append(f"{path.relative_to(_ROOT)}:{number}: {why}\n    {line.strip()}")

    assert not offences, "compatibility vocabulary in documentation:\n" + "\n".join(offences)


# ==============================================================================
# Shape
# ==============================================================================
def test_the_removed_machinery_is_not_back_under_the_same_name() -> None:
    offences: list[str] = []
    for pattern, replacement in _REMOVED_NAMES:
        matcher = re.compile(pattern)
        for path, number, line in _lines((*_SHIPPED_TREES, *_SHIPPED_FILES, *_DOC_FILES, *_DOC_TREES)):
            if matcher.search(line):
                offences.append(
                    f"{path.relative_to(_ROOT)}:{number}: {replacement}\n    {line.strip()}"
                )

    assert not offences, "removed compatibility machinery is back:\n" + "\n".join(offences)


def test_addon_revision_extends_the_published_baseline() -> None:
    versions = _ROOT / "backend" / "alembic" / "versions"
    revisions = sorted(path.stem for path in versions.glob("*.py") if not path.name.startswith("__"))
    assert revisions == [_BASELINE, "0002_connector_addon", "0003_installation_license", "0004_report_branding", "0005_access_management", "0006_report_archive", "0007_delegation", "0008_access_reviews", "0009_external_identity", "0010_session_policies", "0011_scim_provisioning", "0012_audit_evidence", "0013_operations", "0014_mssp_foundation", "0015_customer_experience"]
    assert 'down_revision = "0014_mssp_foundation"' in (versions / "0015_customer_experience.py").read_text()
    assert 'down_revision = "0013_operations"' in (versions / "0014_mssp_foundation.py").read_text()
    assert 'down_revision = "0012_audit_evidence"' in (versions / "0013_operations.py").read_text()
    assert 'down_revision = "0011_scim_provisioning"' in (versions / "0012_audit_evidence.py").read_text()
    assert 'down_revision = "0006_report_archive"' in (versions / "0007_delegation.py").read_text()
    assert 'down_revision = "0007_delegation"' in (versions / "0008_access_reviews.py").read_text()
    assert 'down_revision = "0010_session_policies"' in (versions / "0011_scim_provisioning.py").read_text()
    assert 'down_revision = "0009_external_identity"' in (versions / "0010_session_policies.py").read_text()
    archive = (versions / "0006_report_archive.py").read_text(encoding="utf8")
    assert 'down_revision = "0005_access_management"' in archive
    access = (versions / "0005_access_management.py").read_text(encoding="utf8")
    assert 'down_revision = "0004_report_branding"' in access
    branding = (versions / "0004_report_branding.py").read_text(encoding="utf8")
    assert 'down_revision = "0003_installation_license"' in branding
    licensing = (versions / "0003_installation_license.py").read_text(encoding="utf8")
    assert 'down_revision = "0002_connector_addon"' in licensing
    addon = (versions / "0002_connector_addon.py").read_text(encoding="utf8")
    assert f'down_revision = "{_BASELINE}"' in addon
    assert 'revision = "0002_connector_addon"' in addon


def test_the_baseline_starts_from_nothing() -> None:
    baseline = (_ROOT / "backend" / "alembic" / "versions" / f"{_BASELINE}.py").read_text(
        encoding="utf-8"
    )

    assert re.search(
        r"^down_revision\s*(?::[^=]+)?=\s*None\s*$", baseline, flags=re.M
    ), "the baseline must not follow another revision"


def test_nothing_references_a_revision_that_does_not_exist() -> None:
    """A document or a comment naming a deleted revision is how a reader ends up
    looking for a file that is not there."""
    versions = _ROOT / "backend" / "alembic" / "versions"
    existing = {path.stem for path in versions.glob("*.py")}
    scanned = (
        *_SHIPPED_TREES,
        *_SHIPPED_FILES,
        *_DOC_FILES,
        *_DOC_TREES,
        ".github/workflows",
    )

    stale: list[str] = []
    for path, number, line in _lines(scanned):
        if path.parent == versions:
            continue
        for reference in _REVISION_REFERENCE.findall(line):
            if reference not in existing:
                stale.append(f"{path.relative_to(_ROOT)}:{number}: {reference}\n    {line.strip()}")

    assert not stale, "references to revisions that do not exist:\n" + "\n".join(stale)
