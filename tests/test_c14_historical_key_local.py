"""C14 local historical validity matrix; registry SQL cases remain external acceptance."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import pytest

from signing.key_lifecycle import key_valid_at
from backend.evidence.attestation_verification import (
    AttestationVerificationError, verify_persisted_attestation,
)

UTC = timezone.utc
T = datetime(2026, 10, 11, 3, 25, 17, 420000, tzinfo=UTC)


def key(status="ACTIVE", valid_from=T - timedelta(days=1), valid_until=None, revoked=None,
        activated_at=T - timedelta(days=1)):
    return SimpleNamespace(status=status, valid_from=valid_from, valid_until=valid_until,
                           activated_at=activated_at, revocation_effective_at=revoked)


def test_c14_half_open_rotation_boundary():
    old = key("RETIRED", valid_until=T)
    new = key("ACTIVE", valid_from=T)
    assert key_valid_at(old, T - timedelta(microseconds=1))
    assert not key_valid_at(old, T)
    assert key_valid_at(new, T)


def test_c14_pending_never_historically_authorized():
    assert not key_valid_at(key("PENDING"), T)


def test_c14_before_activation_never_historically_authorized():
    activated = T
    assert not key_valid_at(key("ACTIVE", activated_at=activated), T - timedelta(microseconds=1))
    assert key_valid_at(key("ACTIVE", activated_at=activated), T)


def test_c14_effective_revocation_boundary():
    revoked = key("REVOKED", revoked=T)
    assert key_valid_at(revoked, T - timedelta(microseconds=1))
    assert not key_valid_at(revoked, T)


def test_c14_valid_until_is_half_open():
    k = key("RETIRED", valid_until=T)
    assert key_valid_at(k, T - timedelta(microseconds=1))
    assert not key_valid_at(k, T)


def test_c14_persisted_verifier_requires_trusted_domain():
    with pytest.raises(AttestationVerificationError, match="INVALID_DOMAIN"):
        verify_persisted_attestation(object(), "attestation-without-trusted-domain")
