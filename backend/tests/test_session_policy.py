"""Deterministic checks for the policy decision foundation."""
from datetime import datetime, timedelta, timezone

import pytest

from app.core.session_policy import (
    Evidence, Factor, Limits, SessionStatus, decide_session, effective_limits,
)


START = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)
MANAGED = Limits(30, 8, 10, frozenset({Factor.LOCAL_TOTP, Factor.VERIFIED_IDP}), frozenset({"export"}))
ADMIN = Limits(15, 8, 5, frozenset({Factor.LOCAL_TOTP}), frozenset({"policy"}))


def decision(at, *, limits=MANAGED, evidence=Evidence(Factor.LOCAL_TOTP, START),
             activity=START, operation=None, revoked=False, absolute_floor=None):
    return decide_session(
        at=at, created_at=START, last_activity=activity, limits=limits,
        evidence=evidence, operation=operation, revoked=revoked, absolute_floor=absolute_floor,
    )


def test_intersection_is_order_independent_and_sticky():
    expected = Limits(15, 8, 5, frozenset({Factor.LOCAL_TOTP}), frozenset({"export", "policy"}))
    assert effective_limits([MANAGED, ADMIN]) == expected
    assert effective_limits([ADMIN, MANAGED]) == expected
    assert effective_limits([], previous=expected) == expected
    assert effective_limits([]) is None


def test_incompatible_methods_fail_closed():
    idp_only = Limits(30, 8, 10, frozenset({Factor.VERIFIED_IDP}), frozenset())
    combined = effective_limits([ADMIN, idp_only])
    assert combined is not None
    assert not combined.factors
    assert decision(START, limits=combined).status is SessionStatus.FACTOR_REQUIRED


@pytest.mark.parametrize("minutes,status", [(29, SessionStatus.ACTIVE), (30, SessionStatus.IDLE_EXPIRED)])
def test_idle_boundary(minutes, status):
    assert decision(START + timedelta(minutes=minutes)).status is status


def test_absolute_boundary_and_existing_floor():
    at = START + timedelta(hours=8)
    assert decision(at, activity=at).status is SessionStatus.ABSOLUTE_EXPIRED
    floor = START + timedelta(hours=2)
    assert decision(floor, activity=floor, absolute_floor=floor).status is SessionStatus.ABSOLUTE_EXPIRED


@pytest.mark.parametrize("minutes,status", [(9, SessionStatus.ACTIVE), (10, SessionStatus.REAUTH_REQUIRED)])
def test_privileged_proof_boundary(minutes, status):
    assert decision(START + timedelta(minutes=minutes), operation="export").status is status


def test_invalid_or_missing_evidence_does_not_open_data():
    assert decision(START, evidence=None).status is SessionStatus.FACTOR_REQUIRED
    assert decision(START, evidence=Evidence(Factor.LOCAL_TOTP, START + timedelta(seconds=1))).status is SessionStatus.FACTOR_REQUIRED
    proof = Evidence(Factor.VERIFIED_IDP, START, START + timedelta(minutes=2))
    assert decision(START + timedelta(minutes=2), evidence=proof).status is SessionStatus.FACTOR_REQUIRED


def test_revocation_wins_over_fresh_evidence():
    assert decision(START, revoked=True).status is SessionStatus.REVOKED


@pytest.mark.parametrize("values", [(4, 8, 10), (60, 1, 10), (30, 25, 10), (30, 8, 16)])
def test_policy_range(values):
    with pytest.raises(ValueError):
        Limits(*values, frozenset({Factor.LOCAL_TOTP}), frozenset())
