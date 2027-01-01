"""Internal API for restricted reports. No enrollment or HTTP routes.

The database is the trusted store. A report is permanently classified as
restricted. Its proof, immutable request and bytes must agree before disclosure.
"""
import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
from typing import Literal
from uuid import UUID, uuid4

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access import AccessContext, AccessMode, Action, Subject, SubjectKind, decide_scoped, legacy_subject
from app.core.audit import AuditLogger
from app.core.config import settings
from app.core.exceptions import NotFoundException, ForbiddenException
from app.core.mfa_policy import mfa_required_by_policy
from app.licensing.service import LicenseService
from app.licensing.verifier import LicenseError
from app.models.access import (
    AccessAssetGroup, AccessAssetGroupMember, AccessAssignment, AccessPolicy, AccessReportAsset, AccessReportFile,
    AccessReportProof, AccessReportRecipient, AccessRoleAction,
)
from app.models.report import Report
from app.models.report_branding import ReportBrandingVersion
from app.models.token import RefreshTokenFamily
from app.models.user import User, UserRole
from app.schemas.report import EXECUTIVE_SECTIONS
from app.services import access_report_data as data
from app.services import delegation_sources as edges
from app.services.access_lifecycle import _grants, authorized_collection, authorized_use, grant_rows
from app.services.access_management import _entitled
from app.services.access_policy import event_context, record_denial
from app.services.access_sessions import SessionBinding, live_session
from app.services.admin_invariants import ACTIVE_ADMIN_LOCK_KEY
from app.services.report_branding import ReportBrandingService
from app.services.report_executive import ExecutivePresentation

Template = Literal["standard", "executive_v1"]
_EMPTY = sha256(b"").hexdigest()


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    group: UUID
    recipients: frozenset[UUID] = Field(min_length=1, max_length=32)
    sensitive: bool = False
    template: Template = "standard"


class _Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    request: Request
    installation: UUID
    report: UUID
    revision: int
    instant: datetime
    binding: SessionBinding
    sources: dict[str, dict[str, str]]
    branding: str | None
    confirmation_hash: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")

    @property
    def assets(self) -> frozenset[UUID]:
        return frozenset(UUID(i) for i in self.sources["assets"])


@dataclass(frozen=True)
class Capability:
    group: UUID
    revision: int
    generate: bool
    executive: bool
    sensitive: bool


@dataclass(frozen=True)
class JobStatus:
    id: UUID
    created: datetime
    status: str


@dataclass(frozen=True)
class Entry:
    id: UUID
    created: datetime
    template: Template
    status: str

    @property
    def filename(self) -> str:
        return f"restricted-{self.id}.pdf"


@dataclass(frozen=True)
class _Stored:
    report: Report
    proof: AccessReportProof
    file: AccessReportFile
    manifest: _Manifest
    branding: ExecutivePresentation | None


def _require(ok: bool) -> None:
    if not ok:
        raise NotFoundException("access_object_not_found")


def _seal(proof: AccessReportProof, phase: str) -> str:
    # Check storage integrity across tables, separately from live authorization.
    return data.digest([proof.format_version, proof.source_manifest, phase, proof.artifact_sha256])


def _brand_hash(value: ExecutivePresentation | None) -> str | None:
    return data.digest(asdict(value)) if value else None


def _matches(
    p: AccessReportProof, r: Report, m: _Manifest, profile: ExecutivePresentation | None,
    seal: str, phase: str, digest: str,
) -> bool:
    """The page and the single-file loader use the same proof and metadata rules."""
    return (
        p.format_version == 1 and p.action == Action.REPORTS_GENERATE.value
        and seal == _seal(p, phase) and m.report == r.id == p.report_id
        and p.installation_id == m.installation and m.revision == p.policy_revision
        and p.actor_id == m.binding.user_id == r.created_by
        and p.asset_group_id == m.request.group and m.request.sensitive == p.sensitive
        and r.status == "restricted" and not r.file_path and r.template == m.request.template
        and (profile is not None) == (r.template == "executive_v1")
        and m.branding == _brand_hash(profile)
        and r.sections == (list(EXECUTIVE_SECTIONS) if profile else None)
        and set(m.sources) == set(data.SECTIONS) and bool(m.assets)
        and digest == p.artifact_sha256
    )


def _session(binding: SessionBinding) -> bool:
    return (isinstance(binding, SessionBinding) and binding.method in ("password", "oidc")
            and binding.expires > datetime.now(timezone.utc).timestamp())


def _active(user: User) -> bool:
    return bool(user.is_active and not user.must_change_password and not user.must_enrol_mfa
                and not mfa_required_by_policy(user.role, user.totp_enabled_at))


async def _area(db: AsyncSession, group: UUID) -> frozenset[UUID]:
    return frozenset(await db.scalars(
        select(AccessAssetGroupMember.asset_id).join(
            AccessAssetGroup, AccessAssetGroup.id == AccessAssetGroupMember.group_id
        ).where(AccessAssetGroup.id == group, AccessAssetGroup.is_active.is_(True))
    ))


async def _reader(db: AsyncSession, uid: UUID, context: AccessContext) -> User:
    user = await db.get(User, uid, populate_existing=True, with_for_update={"read": True})
    if (not user or not _active(user) or legacy_subject(user).mode != AccessMode.MANAGED
            or user.role == UserRole.admin or not context.feature_available):
        raise NotFoundException("access_object_not_found")
    return user


async def _covers(db: AsyncSession, uid: UUID, context: AccessContext, m: _Manifest) -> bool:
    subject = Subject(uid, SubjectKind.HUMAN, AccessMode.MANAGED, installation_id=context.installation_id)
    result = decide_scoped(subject, context, Action.REPORTS_READ, await _grants(db, uid, context))
    scope = result.data_filter
    return bool(result.allowed and scope and scope.permits(m.assets)
                and (not m.request.sensitive or m.assets <= scope.sensitive_asset_ids))


def report_confirmation_target(request: Request, revision: int | None) -> str:
    from app.services.session_receipts import request_digest

    payload = request.model_dump(mode="json")
    payload["recipients"] = sorted(payload["recipients"])
    return request_digest("access.report.submit", {"request": payload, "revision": revision})


def download_confirmation_target(rid: UUID) -> str:
    from app.services.session_receipts import request_digest

    return request_digest("access.report.download", {"report": str(rid)})


class Archive:
    def __init__(self, db: AsyncSession, license_service: LicenseService | None = None):
        self.db = db
        self.license = license_service or LicenseService(db)
        if self.license.db is not db:
            raise ValueError("Use the same transaction")
        self.brand = ReportBrandingService(db, self.license)

    async def _audit(self, uid: UUID | None, rid: UUID, operation: str, revision: int) -> None:
        await AuditLogger.emit(
            self.db, user_id=uid, action="access.report", ip_address=None,
            details={**await event_context(self.db, uid or rid), "target_id": str(rid),
                     "operation": operation, "revision": revision, "result": "allowed"},
            require_persistence=True, commit=False,
        )

    async def _presentation(self, version: int | None) -> ExecutivePresentation | None:
        if version is None:
            return None
        profile = await self.db.get(ReportBrandingVersion, version, populate_existing=True)
        if not profile:
            raise NotFoundException("access_object_not_found")
        return ExecutivePresentation(tuple(EXECUTIVE_SECTIONS), version, profile.display_name,
                                     profile.accent_color, profile.logo_png)

    async def _require_generation_group(self, uid: UUID, group: UUID) -> None:
        installation = UUID((await self.license.row()).deployment_id)
        _require(await self.db.scalar(grant_rows(uid, installation).where(
            AccessAssignment.asset_group_id == group,
            AccessRoleAction.action == Action.REPORTS_GENERATE.value,
        ).limit(1)) is not None)

    async def _audience(self, m: _Manifest, revision: int) -> None:
        context = AccessContext(m.installation, revision, await _entitled(self.license))
        for uid in sorted(m.request.recipients):
            await _reader(self.db, uid, context)
            _require(await _covers(self.db, uid, context, m))

    async def capabilities(self, binding: SessionBinding) -> list[Capability]:
        """Offer only directly or indirectly assigned, fully covered groups."""
        _require(_session(binding))
        async with authorized_collection(
            self.db, binding, Action.REPORTS_READ, target_id=binding.user_id, license_service=self.license,
        ) as use:
            installation = UUID((await self.license.row()).deployment_id)
            groups = grant_rows(binding.user_id, installation).with_only_columns(
                AccessRoleAction.action, AccessAssignment.asset_group_id,
            ).distinct().where(
                AccessRoleAction.action.in_((Action.REPORTS_READ.value, Action.REPORTS_GENERATE.value))
            )
            visible: dict[UUID, set[str]] = {}
            for action, gid in await self.db.execute(groups):
                if not isinstance(gid, UUID) or not isinstance(action, str):
                    raise HTTPException(503, "access_policy_unavailable")
                visible.setdefault(gid, set()).add(action)
            full = AccessContext(UUID((await self.license.row()).deployment_id), use.revision,
                                 await _entitled(self.license))
            subject = Subject(binding.user_id, SubjectKind.HUMAN, AccessMode.MANAGED,
                              installation_id=full.installation_id)
            write = decide_scoped(subject, full, Action.REPORTS_GENERATE,
                                  await _grants(self.db, binding.user_id, full)).data_filter
            try:
                await self.brand.require_feature()
                executive = True
            except HTTPException as exc:
                if exc.status_code != 403:
                    raise
                executive = False
            result = []
            for group, actions in sorted(visible.items()):
                ids = await _area(self.db, group)
                if use.scope.permits(ids):
                    can = bool(Action.REPORTS_GENERATE.value in actions and write and write.permits(ids))
                    result.append(Capability(group, use.revision, can, can and executive,
                                             bool(can and write and ids <= write.sensitive_asset_ids)))
        return result

    async def submit(self, binding: SessionBinding, request: Request, *, revision: int | None = None,
                     receipt_token: str | None = None) -> UUID:
        """Return only after commit. Dispatch by this UUID, including on broker retry."""
        rid = uuid4()
        _require(_session(binding))
        if receipt_token is not None and revision is None:
            raise ForbiddenException("access_revision_required")
        async with authorized_collection(
            self.db, binding, Action.REPORTS_GENERATE, target_id=rid,
            sensitive=request.sensitive, license_service=self.license, expected_revision=revision,
            receipt_token=receipt_token, receipt_target=report_confirmation_target(request, revision),
        ) as use:
            # The installation row is locked by authorized_collection. Serialize
            # admissions without exposing a shared queue count or job row.
            pending = await self.db.scalar(select(func.count()).select_from(AccessReportFile).where(
                AccessReportFile.phase == "queued",
            ))
            if pending is None or pending >= settings.REPORT_QUEUE_MAX_PENDING:
                raise HTTPException(429, "access_queue_unavailable")
            await self._require_generation_group(binding.user_id, request.group)
            assets = await _area(self.db, request.group)
            _require(use.scope.permits(assets) and (not request.sensitive or assets <= use.scope.sensitive_asset_ids))
            version = None
            if request.template == "executive_v1":
                await self.brand.require_feature()
                # The editor also needs the license lock before changing the
                # pointer. Read the committed version without inverting lock order.
                version = (await self.brand.current()).version
            presentation = await self._presentation(version)
            now = datetime.now(timezone.utc)
            try:
                rows = await data.snapshot(self.db, assets, request.sensitive)
            except ValueError:
                raise NotFoundException("access_object_not_found") from None
            m = _Manifest(
                request=request, installation=UUID((await self.license.row()).deployment_id),
                report=rid, revision=use.revision, instant=now, binding=binding,
                sources=data.evidence(rows), branding=_brand_hash(presentation),
                confirmation_hash=use.confirmation_hash,
            )
            await self._audience(m, use.revision)
            self.db.add(Report(
                id=rid, report_name="Restricted report", created_by=binding.user_id,
                file_path="", status="restricted", template=request.template,
                sections=list(EXECUTIVE_SECTIONS) if version else None, branding_version=version,
            ))
            await self.db.flush()
            proof = AccessReportProof(
                report_id=rid, installation_id=m.installation, actor_id=binding.user_id,
                asset_group_id=request.group, policy_revision=m.revision, format_version=1,
                action=Action.REPORTS_GENERATE.value, sensitive=request.sensitive,
                source_manifest=m.model_dump(mode="json"), artifact_sha256=_EMPTY,
            )
            self.db.add(proof)
            await self.db.flush()
            self.db.add_all(AccessReportAsset(report_id=rid, asset_id=i) for i in assets)
            self.db.add_all(AccessReportRecipient(report_id=rid, user_id=i) for i in request.recipients)
            self.db.add(AccessReportFile(report_id=rid, phase="queued", seal=_seal(proof, "queued")))
            await self._audit(binding.user_id, rid, "submit", m.revision)
            if presentation:
                await self.brand.require_feature()
        return rid

    async def _page_proofs(
        self, report_ids: set[UUID], uid: UUID, context: AccessContext
    ) -> dict[UUID, tuple[_Manifest, str]]:
        """Verify ready, non-sensitive index entries without releasing PDF bytes."""
        if not report_ids:
            return {}
        db = self.db
        pg = db.get_bind().dialect.name == "postgresql"
        scope = decide_scoped(
            Subject(uid, SubjectKind.HUMAN, AccessMode.MANAGED, installation_id=context.installation_id),
            context, Action.REPORTS_READ, await _grants(db, uid, context),
        )
        if not scope.allowed or not scope.data_filter:
            return {}
        f = AccessReportFile
        p = AccessReportProof
        brand = ReportBrandingVersion
        # On PostgreSQL check the payload in the locked query. A page must not
        # materialize 50 potentially large files just to display their dates.
        payload = f.payload
        digest = func.sha256(payload) if pg else payload
        prefix = func.substr(payload, 1, 5)
        stmt = (
            select(p, Report, brand, f.seal, digest, prefix)
            .select_from(p).join(f, f.report_id == p.report_id)
            .join(Report, Report.id == p.report_id)
            .outerjoin(brand, brand.version == Report.branding_version)
            .where(p.report_id.in_(report_ids), f.phase == "ready",
                   p.installation_id == context.installation_id, p.sensitive.is_(False))
            .order_by(p.report_id)
            .execution_options(populate_existing=True)
            .with_for_update(of=f, read=True)
        )
        items = (await db.execute(stmt)).tuples().all()
        if not items:
            return {}
        assets: dict[UUID, set[UUID]] = {}
        audience: dict[UUID, set[UUID]] = {}
        areas: dict[UUID, set[UUID]] = {}
        for rid, aid in await db.execute(select(
            AccessReportAsset.report_id, AccessReportAsset.asset_id
        ).where(AccessReportAsset.report_id.in_(report_ids))):
            assets.setdefault(rid, set()).add(aid)
        for rid, person in await db.execute(select(
            AccessReportRecipient.report_id, AccessReportRecipient.user_id
        ).where(AccessReportRecipient.report_id.in_(report_ids))):
            audience.setdefault(rid, set()).add(person)
        for gid, aid in await db.execute(select(
            AccessAssetGroupMember.group_id, AccessAssetGroupMember.asset_id
        ).join(AccessAssetGroup, AccessAssetGroup.id == AccessAssetGroupMember.group_id).where(
            AccessAssetGroup.id.in_({item[0].asset_group_id for item in items}),
            AccessAssetGroup.is_active.is_(True)
        )):
            areas.setdefault(gid, set()).add(aid)
        artifacts: dict[UUID, str] = {}
        candidates: dict[UUID, _Manifest] = {}
        for proof, report, profile, seal, value, header in items:
            if not value or bytes(header) != b"%PDF-":
                continue
            try:
                presentation = (
                    ExecutivePresentation(tuple(EXECUTIVE_SECTIONS), profile.version, profile.display_name,
                                          profile.accent_color, profile.logo_png)
                    if profile else None
                )
                m = _Manifest.model_validate(proof.source_manifest)
                if not (
                    m.report == proof.report_id == report.id
                    and m.installation == context.installation_id
                    and not m.request.sensitive and uid in m.request.recipients
                    and m.request.recipients == audience.get(m.report)
                    and m.assets == assets.get(m.report)
                    and m.assets <= areas.get(m.request.group, set())
                    and scope.data_filter.permits(m.assets)
                    and (report.branding_version is None) == (profile is None)
                    and _matches(proof, report, m, presentation, seal, "ready",
                                 bytes(value).hex() if pg else sha256(value).hexdigest())
                ):
                    continue
                candidates[m.report] = m
                artifacts[m.report] = proof.artifact_sha256
            except (ValueError, TypeError, KeyError):
                continue
        valid = await data.verified_indexes(db, {rid: (item.assets, item.sources)
                                                for rid, item in candidates.items()})
        return {rid: (candidates[rid], artifacts[rid]) for rid in valid}

    async def _load(self, rid: UUID, *, write: bool = False) -> _Stored:
        db = self.db
        f = await db.get(AccessReportFile, rid, populate_existing=True, with_for_update={"read": not write})
        p = await db.get(AccessReportProof, rid, populate_existing=True)
        r = await db.get(Report, rid, populate_existing=True)
        if not f or not p or not r:
            raise NotFoundException("access_object_not_found")
        try:
            m = _Manifest.model_validate(p.source_manifest)
            profile = await self._presentation(r.branding_version)
            _require(
                _matches(p, r, m, profile, f.seal, f.phase, sha256(f.payload or b"").hexdigest())
                and m.report == rid
                and m.assets == frozenset(await db.scalars(select(AccessReportAsset.asset_id).where(
                    AccessReportAsset.report_id == rid)))
                and m.request.recipients == frozenset(await db.scalars(select(AccessReportRecipient.user_id).where(
                    AccessReportRecipient.report_id == rid)))
                and ((f.phase == "ready" and bool(f.payload and f.payload.startswith(b"%PDF-")))
                     or (f.phase in ("queued", "cancelled") and f.payload is None))
            )
        except (ValueError, KeyError, TypeError):
            raise NotFoundException("access_object_not_found") from None
        return _Stored(r, p, f, m, profile)

    async def _work(
        self, rid: UUID, expected: _Manifest, output: bytes | None = None,
    ) -> tuple[data.Rows, ExecutivePresentation | None]:
        async with authorized_use(
            self.db, expected.binding, Action.REPORTS_GENERATE, target_id=rid,
            linked_assets=expected.assets, sensitive=expected.request.sensitive, license_service=self.license,
            receipt_target=report_confirmation_target(expected.request, expected.revision),
            work_confirmation_hash=expected.confirmation_hash,
        ) as use:
            stored = await self._load(rid, write=True)
            _require(stored.file.phase == "queued" and stored.manifest == expected)
            _require(expected.installation == UUID((await self.license.row()).deployment_id))
            _require(expected.assets <= await _area(self.db, expected.request.group))
            await self._require_generation_group(expected.binding.user_id, expected.request.group)
            await self._audience(expected, use.revision)
            if stored.branding:
                await self.brand.require_feature()
            rows = await data.snapshot(self.db, expected.assets, expected.request.sensitive, expected.sources)
            if output is not None:
                _require(output.startswith(b"%PDF-") and output.rstrip().endswith(b"%%EOF"))
                stored.file.payload = output
                stored.proof.artifact_sha256 = sha256(output).hexdigest()
                stored.file.phase = "ready"
                stored.file.seal = _seal(stored.proof, "ready")
                await self._audit(expected.binding.user_id, rid, "publish", use.revision)
                if stored.branding:
                    await self.brand.require_feature()
        return rows, stored.branding

    async def _reject(self, rid: UUID) -> None:
        # Never downgrade an already committed result on uncertain delivery.
        async with self.db.begin():
            f = await self.db.get(AccessReportFile, rid, populate_existing=True, with_for_update=True)
            proof = await self.db.get(AccessReportProof, rid, populate_existing=True)
            if f and proof and f.phase == "queued":
                if f.seal == _seal(proof, f.phase):
                    f.phase = "cancelled"
                    f.seal = _seal(proof, f.phase)
                await self._audit(proof.actor_id, rid, "cancel", proof.policy_revision)

    async def execute(self, rid: UUID) -> None:
        """Idempotent consumer. No ready state, result or filename on the broker."""
        try:
            async with self.db.begin():
                stored = await self._load(rid)
                if stored.file.phase != "queued":
                    return
                m = stored.manifest
            rows, profile = await self._work(rid, m)
            # No DB transaction during CPU-heavy rendering. Process death loses
            # only private memory. The same request can be delivered again.
            document = await asyncio.wait_for(
                asyncio.to_thread(data.render, rows, m.instant, profile),
                timeout=settings.REPORT_GENERATION_TIMEOUT_SECONDS,
            )
            await self._work(rid, m, document)
        except HTTPException as exc:
            await self.db.rollback()
            if exc.status_code >= 500:
                raise ConnectionError("report_state_unavailable") from None
            await self._reject(rid)
        except ValueError:
            await self.db.rollback()
            await self._reject(rid)
        except BaseException:
            await self.db.rollback()
            raise

    @asynccontextmanager
    async def _access(
        self, binding: SessionBinding, rid: UUID, operation: str, *, receipt_token: str | None = None,
    ) -> AsyncIterator[tuple[bool, AccessContext]]:
        db = self.db
        if db.dirty or db.new or db.deleted or db.in_nested_transaction():
            raise RuntimeError("Archive requires a clean transaction")
        _require(_session(binding) and not settings.DEMO_MODE)
        try:
            if db.get_bind().dialect.name == "postgresql":
                await db.execute(text("SELECT pg_advisory_xact_lock_shared(:key)"), {"key": ACTIVE_ADMIN_LOCK_KEY})
            policy = await db.get(AccessPolicy, 1, populate_existing=True)
            user = await db.get(User, binding.user_id, populate_existing=True, with_for_update={"read": True})
            if not policy or not user or user.cx_only or not _active(user) or user.access_version != binding.version:
                raise NotFoundException("access_object_not_found")
            admin = (legacy_subject(user).mode is AccessMode.LEGACY and user.role == UserRole.admin)
            if admin:
                if binding.method == "oidc":
                    from app.services.identity import oidc_session_active

                    _require(await oidc_session_active(db, user.id, binding.family_id, lock=True))
                else:
                    family = await db.scalar(select(RefreshTokenFamily.id).where(
                        RefreshTokenFamily.family_id == binding.family_id, RefreshTokenFamily.user_id == user.id,
                        RefreshTokenFamily.revoked.is_(False),
                    ).with_for_update())
                    _require(family is not None)
            else:
                _require(await live_session(db, user, binding, lock=True))
            from app.services.family_assurance import require_runtime
            from app.services.session_receipts import consume_receipt, receipt_still_current, selected_operations

            assurance_operation = "restricted_report" if operation == "download" else None
            classes: frozenset[str] = frozenset()
            if assurance_operation:
                sensitive_report = await db.scalar(select(AccessReportProof.sensitive).where(
                    AccessReportProof.report_id == rid,
                ))
                _require(sensitive_report is not None)
                classes = frozenset({assurance_operation, "sensitive"} if sensitive_report else {assurance_operation})
            assurance = await require_runtime(db, user, binding.family_id, binding.method, datetime.now(timezone.utc),
                                              operation=classes)
            assurance_row = assurance[1] if assurance is not None else None
            confirmation = None
            if assurance_operation and selected_operations(assurance_row, classes):
                assert assurance_row is not None
                confirmation = await consume_receipt(
                    db, row=assurance_row, user_id=user.id, purpose=assurance_operation,
                    target_hash=download_confirmation_target(rid), revision=policy.revision,
                    token=receipt_token, at=datetime.now(timezone.utc),
                )
            row = await self.license.row(lock=True)
            context = AccessContext(UUID(row.deployment_id), policy.revision, await _entitled(self.license))
            _require(admin or context.feature_available)
            deadlines: set = set()
            db.info["access_deadlines"] = deadlines
            yield admin, context
            await self._audit(user.id, rid, operation, context.revision)
            _require(_session(binding) and (admin or await _entitled(self.license)))
            _require(not deadlines or edges.now() < min(deadlines))
            current = await require_runtime(db, user, binding.family_id, binding.method, datetime.now(timezone.utc),
                                            operation=classes)
            if confirmation is not None and (
                current is None or current[1] is None
                or not receipt_still_current(confirmation, current[1], datetime.now(timezone.utc))
            ):
                raise ForbiddenException("reauthentication_required")
            await db.commit()
        except HTTPException:
            await db.rollback()
            await record_denial(db, binding.user_id, operation, rid, "unavailable", method=binding.method)
            raise
        except (SQLAlchemyError, LicenseError):
            await db.rollback()
            raise HTTPException(503, "access_policy_unavailable") from None
        except BaseException:
            await db.rollback()
            raise

        finally:
            db.info.pop("access_deadlines", None)

    async def _visible(self, rid: UUID, uid: UUID, admin: bool, context: AccessContext) -> _Stored:
        stored = await self._load(rid)
        m = stored.manifest
        _require(m.installation == context.installation_id)
        if stored.file.phase != "ready":
            # Private job status is for the initiating user only.
            _require(uid == m.binding.user_id)
        if not admin:
            _require(uid in m.request.recipients and await _covers(self.db, uid, context, m))
            _require(m.assets <= await _area(self.db, m.request.group))
            try:
                await data.snapshot(self.db, m.assets, m.request.sensitive, m.sources)
            except ValueError:
                raise NotFoundException("access_object_not_found") from None
        return stored

    @staticmethod
    def _entry(stored: _Stored) -> Entry:
        m = stored.manifest
        return Entry(m.report, m.instant, m.request.template, stored.file.phase)

    async def jobs(self, binding: SessionBinding, rid: UUID | None = None) -> list[JobStatus]:
        """Even a reader with the PDF cannot inspect the author's job."""
        result = []
        async with self._access(binding, rid or binding.user_id, "jobs") as (admin, context):
            query = select(AccessReportProof.report_id).where(
                AccessReportProof.actor_id == binding.user_id,
                AccessReportProof.installation_id == context.installation_id,
            ).order_by(AccessReportProof.created_at.desc(), AccessReportProof.report_id)
            if rid is not None:
                query = query.where(AccessReportProof.report_id == rid)
            for key in await self.db.scalars(query):
                try:
                    stored = await self._visible(key, binding.user_id, admin, context)
                except NotFoundException:
                    continue
                result.append(JobStatus(key, stored.manifest.instant, stored.file.phase))
            _require(rid is None or bool(result))
        return result

    async def entries(self, binding: SessionBinding) -> list[Entry]:
        """No pre-filter count, page, search hint or shared metadata."""
        entries = []
        async with self._access(binding, binding.user_id, "list") as (admin, context):
            query = select(AccessReportProof.report_id).where(
                AccessReportProof.installation_id == context.installation_id
            ).order_by(AccessReportProof.created_at.desc(), AccessReportProof.report_id)
            if not admin:
                query = query.join(AccessReportRecipient).where(AccessReportRecipient.user_id == binding.user_id)
            for rid in await self.db.scalars(query):
                try:
                    stored = await self._visible(rid, binding.user_id, admin, context)
                except NotFoundException:
                    continue
                entries.append(self._entry(stored))
        return entries

    async def detail(self, binding: SessionBinding, rid: UUID) -> Entry:
        async with self._access(binding, rid, "detail") as (admin, context):
            entry = self._entry(await self._visible(rid, binding.user_id, admin, context))
        return entry

    async def download(self, binding: SessionBinding, rid: UUID, *, receipt_token: str | None = None) -> bytes:
        async with self._access(binding, rid, "download", receipt_token=receipt_token) as (admin, context):
            stored = await self._visible(rid, binding.user_id, admin, context)
            payload = stored.file.payload
            if not payload or stored.file.phase != "ready":
                raise NotFoundException("access_object_not_found")
        return payload

    async def remove(self, binding: SessionBinding, rid: UUID) -> None:
        """An explicit admin removal also cancels work in progress."""
        async with self._access(binding, rid, "remove") as (admin, context):
            _require(admin)
            stored = await self._load(rid, write=True)
            _require(stored.manifest.installation == context.installation_id)
            await self.db.delete(stored.report)
