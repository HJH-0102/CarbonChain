import sys
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "backend"))

from eth_account import Account
from signing.evidence_typed_data import (
    EvidenceDomain, assertion_message, recover_evidence_assertion,
    sign_evidence_assertion, text_hash, typed_data_digest, assertion_to_json,
    assertion_from_json, validate_public_key, public_key_bytes, digest_bytes,
)


PRIVATE_KEY = "0x" + "11" * 32  # TEST VECTOR ONLY; never provision to a runtime.
DOMAIN = EvidenceDomain(31337, "0x0000000000000000000000000000000000000123", test_only=True)


def message():
    return assertion_message(
        manifest_digest="sha256:" + "22" * 32, package_id="pkg-0001",
        subject_type="battery", subject_id="BAT-0001", operation_id="OP-0001",
        operation_type="carbon.calculation", evidence_version=1,
        organization_code="ORG-MANUFACTURER", key_id="key-mfg-001",
        purpose="evidence.assert", signed_at=1791650000, deadline=1791650300,
        nonce=bytes.fromhex("33" * 32),
    )


def test_evidence_assertion_is_exactly_bound_and_recoverable():
    msg = message()
    sig = sign_evidence_assertion(PRIVATE_KEY, DOMAIN, msg)
    assert recover_evidence_assertion(DOMAIN, msg, sig) == Account.from_key(PRIVATE_KEY).address
    assert len(typed_data_digest(DOMAIN, msg)) == 32
    assert text_hash("e\u0301") == text_hash("é")


def test_purpose_and_domain_are_signature_bound():
    msg = message()
    sig = sign_evidence_assertion(PRIVATE_KEY, DOMAIN, msg)
    changed = {**msg, "purposeHash": text_hash("certificate.issue")}
    assert recover_evidence_assertion(DOMAIN, changed, sig) != Account.from_key(PRIVATE_KEY).address
    assert recover_evidence_assertion(EvidenceDomain(31338, DOMAIN.verifying_contract, True), msg, sig) != Account.from_key(PRIVATE_KEY).address


def test_production_domain_fails_closed():
    from signing.evidence_typed_data import EvidenceSigningError, production_domain
    try:
        production_domain(None, None)
    except EvidenceSigningError as exc:
        assert str(exc) == "SIGNING_DOMAIN_NOT_CONFIGURED"
    else:
        raise AssertionError("missing production domain must fail closed")


def test_assertion_json_round_trip_and_strict_digest():
    msg = message()
    assert assertion_from_json(assertion_to_json(msg)) == msg
    with pytest.raises(Exception): digest_bytes("sha256:" + "A" * 64)
    with pytest.raises(Exception): digest_bytes("sha256:" + "0" * 63)


def test_public_key_is_canonical_and_bound_to_address():
    account = Account.from_key(PRIVATE_KEY)
    public = public_key_bytes(PRIVATE_KEY)
    assert len(public) == 65 and public[0] == 4
    validate_public_key(public, bytes.fromhex(account.address[2:]))
    with pytest.raises(Exception): validate_public_key(public[1:], bytes.fromhex(account.address[2:]))
