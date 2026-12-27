"""Storage and fail-closed boundaries for persisted access mode."""
import uuid

import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.exc import IntegrityError

from app.core.access import AccessMode, legacy_subject
from app.models.access import (
    AccessAssetGroup, AccessAssetGroupMember, AccessAssignment, AccessPolicy,
    AccessReportAsset, AccessReportProof, AccessReportRecipient, AccessRole,
    AccessRoleAction, AccessUserGroup, AccessUserGroupMember,
)
from app.models.asset import Asset
from app.models.report import Report
from app.models.user import User


async def test_managed_mode_from_database_closes_legacy_routes(client, db_session, test_admin, auth_headers_admin):
    assert legacy_subject(test_admin).mode is AccessMode.LEGACY
    test_admin.access_mode = "managed"
    await db_session.commit()
    await db_session.refresh(test_admin)
    assert legacy_subject(test_admin).mode is AccessMode.MANAGED
    for path in ("/api/v1/assets", "/api/v1/jobs", "/api/v1/settings", "/api/v1/reports"):
        response = await client.get(path, headers=auth_headers_admin)
        assert response.status_code == 403
    assert legacy_subject(User(id=uuid.uuid4(), role="admin", access_mode="unknown")).mode is None


async def test_storage_constraints_and_proof_history(db_session, test_admin, test_viewer):
    db = db_session
    policy = await db.get(AccessPolicy, 1)
    assert policy and policy.revision == 1 and not policy.protected_enrollment

    role = AccessRole(name="Reader", name_key="reader")
    people = AccessUserGroup(name="North", name_key="north")
    area = AccessAssetGroup(name="Assets North", name_key="assets north")
    asset = Asset(asset_type="domain", asset_value="eam.example.invalid", normalized_value="eam.example.invalid")
    report = Report(report_name="synthetic", file_path="synthetic.pdf", status="completed")
    db.add_all([role, people, area, asset, report])
    await db.flush()
    db.add_all([
        AccessRoleAction(role_id=role.id, action="assets.read"),
        AccessUserGroupMember(group_id=people.id, user_id=test_viewer.id),
        AccessAssetGroupMember(group_id=area.id, asset_id=asset.id),
        AccessAssignment(user_group_id=people.id, role_id=role.id, asset_group_id=area.id, created_by=test_admin.id),
        AccessAssignment(user_id=test_viewer.id, role_id=role.id, asset_group_id=area.id, created_by=test_admin.id),
    ])
    await db.flush()
    for invalid in [
        AccessRole(name=" READER ", name_key="reader"),
        AccessRole(name="Other", name_key="wrong"),
        AccessRoleAction(role_id=role.id, action="unknown"),
        AccessUserGroupMember(group_id=people.id, user_id=test_viewer.id),
        AccessAssetGroupMember(group_id=area.id, asset_id=asset.id),
        AccessAssignment(role_id=role.id, asset_group_id=area.id),
        AccessAssignment(user_id=test_viewer.id, user_group_id=people.id, role_id=role.id, asset_group_id=area.id),
        AccessAssignment(user_id=test_viewer.id, role_id=role.id, asset_group_id=area.id),
        AccessAssignment(user_group_id=people.id, role_id=role.id, asset_group_id=area.id),
        AccessAssignment(user_id=test_viewer.id, role_id=role.id, asset_group_id=uuid.uuid4()),
    ]:
        with pytest.raises(IntegrityError):
            async with db.begin_nested():
                db.add(invalid)
                await db.flush()
    proof = AccessReportProof(
        report_id=report.id, installation_id=uuid.uuid4(), actor_id=test_admin.id,
        asset_group_id=area.id, policy_revision=1, format_version=1,
        action="reports.generate", artifact_sha256="a" * 64, source_manifest={"synthetic": True}, sensitive=False,
    )
    db.add(proof)
    await db.flush()
    db.add_all([
        AccessReportAsset(report_id=report.id, asset_id=asset.id),
        AccessReportRecipient(report_id=report.id, user_id=test_viewer.id),
    ])
    await db.flush()
    old_asset_id, report_id = asset.id, report.id
    # A resource deletion must first revoke its policy relations in a
    # versioned transaction. Historical proof IDs remain after that removal.
    with pytest.raises(IntegrityError):
        async with db.begin_nested():
            await db.execute(delete(Asset).where(Asset.id == old_asset_id))
    with pytest.raises(IntegrityError):
        async with db.begin_nested():
            await db.execute(delete(User).where(User.id == test_viewer.id))
    await db.execute(delete(AccessAssetGroupMember).where(AccessAssetGroupMember.asset_id == old_asset_id))
    await db.execute(delete(Asset).where(Asset.id == old_asset_id))
    assert (await db.execute(select(AccessAssetGroupMember).where(
        AccessAssetGroupMember.asset_id == old_asset_id
    ))).scalar_one_or_none() is None
    assert (await db.execute(select(AccessReportAsset.asset_id).where(
        AccessReportAsset.report_id == report_id
    ))).scalar_one() == old_asset_id
    await db.execute(delete(Report).where(Report.id == report_id))
    assert (await db.execute(select(AccessReportProof).where(
        AccessReportProof.report_id == report_id
    ))).scalar_one_or_none() is None
    assert (await db.execute(select(AccessReportRecipient).where(
        AccessReportRecipient.report_id == report_id
    ))).scalar_one_or_none() is None


async def test_invalid_user_mode_and_version_refused_by_database(db_session, test_viewer):
    for column, value in (("access_mode", "unknown"), ("access_version", 0)):
        # Fixed identifiers above; user values remain parameters.
        with pytest.raises(IntegrityError):
            async with db_session.begin_nested():
                await db_session.execute(text(f"UPDATE users SET {column}=:v WHERE id=:id"), {"v": value, "id": test_viewer.id.hex})
