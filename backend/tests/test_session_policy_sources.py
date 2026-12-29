"""Synthetic policy source and IdP assurance checks."""
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from app.core.session_policy import Factor
from app.models.session_policy import ProviderAssuranceProfile
from app.services.identity import provider_key
from app.services.session_policies import verified_idp_evidence


NOW = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)
ISSUER = "https://synthetic.example.invalid"
CLIENT = "synthetic-client"


@pytest.fixture
def source(monkeypatch):
    monkeypatch.setattr("app.services.identity.settings.OIDC_ISSUER_URL", ISSUER)
    monkeypatch.setattr("app.services.identity.settings.OIDC_CLIENT_ID", CLIENT)
    monkeypatch.setattr("app.services.identity.settings.OIDC_CLIENT_SECRET", "synthetic-test-secret")
    installation = uuid4()
    profile = ProviderAssuranceProfile(
        installation_id=installation, provider_key=provider_key(ISSUER, CLIENT),
        version=1, issuer=ISSUER, client_id=CLIENT, enabled=True,
        accepted_acr=["synthetic-assurance"], required_amr=["pwd", "otp"],
        max_age_seconds=300, changed_at=NOW, approved_by=uuid4(),
    )
    claims = {
        "iss": ISSUER, "sub": "synthetic-person", "acr": "synthetic-assurance",
        "amr": ["pwd", "otp"], "auth_time": int(NOW.timestamp()),
        "iat": int(NOW.timestamp()), "exp": int((NOW + timedelta(minutes=10)).timestamp()),
    }
    return installation, profile, claims


def normalize(source, at=NOW):
    installation, profile, claims = source
    return verified_idp_evidence(
        claims, profile=profile, installation_id=installation,
        expected_issuer=ISSUER, expected_subject="synthetic-person", at=at,
    )


def test_approved_profile_has_bounded_evidence(source):
    evidence = normalize(source)
    assert evidence is not None
    assert evidence.factor is Factor.VERIFIED_IDP
    assert evidence.verified_at == NOW
    assert evidence.valid_until == NOW + timedelta(minutes=5)
    assert normalize(source, NOW + timedelta(minutes=5)) is None


@pytest.mark.parametrize("field,value", [
    ("auth_time", None), ("auth_time", "1735400000"), ("acr", "not-approved"),
    ("amr", ["mfa"]), ("amr", ["pwd"]), ("amr", ["pwd", 7]),
    ("sub", "another-person"), ("iss", "https://another.example.invalid"),
])
def test_only_trusted_factor_claims_are_normalized(source, field, value):
    source[2][field] = value
    assert normalize(source) is None


def test_profile_disabled_or_wrong_installation_denies(source):
    source[1].enabled = False
    assert normalize(source) is None
    source[1].enabled = True
    source[1].installation_id = uuid4()
    assert normalize(source) is None


def test_generic_mfa_label_is_not_factor_semantics(source):
    source[1].required_amr = ["mfa"]
    source[2]["amr"] = ["mfa"]
    assert normalize(source) is None



def test_two_methods_in_one_factor_category_are_not_mfa(source):
    source[1].required_amr = ["pwd", "pin"]
    source[2]["amr"] = ["pwd", "pin"]
    assert normalize(source) is None


def test_profile_change_cannot_approve_an_earlier_assertion(source):
    source[1].changed_at = NOW + timedelta(seconds=1)
    assert normalize(source, NOW + timedelta(seconds=2)) is None
