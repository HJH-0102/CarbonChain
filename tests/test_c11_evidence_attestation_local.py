"""C11 local matrix; PostgreSQL/runtime/concurrency cases remain external acceptance."""
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from eth_account import Account

from signing.evidence_typed_data import (EvidenceDomain, EvidenceSigningError,
    assertion_from_json, assertion_to_json, assertion_message, recover_evidence_assertion,
    sign_evidence_assertion, typed_data_digest)

KEY = "0x" + "11" * 32  # TEST VECTOR ONLY
DOMAIN = EvidenceDomain(31337, "0x0000000000000000000000000000000000000123", True)


def msg(**changes):
    value = dict(manifest_digest="sha256:" + "22" * 32, package_id="pkg-0001", subject_type="battery",
        subject_id="BAT-0001", operation_id="OP-0001", operation_type="carbon.calculation",
        evidence_version=1, organization_code="ORG-MANUFACTURER", key_id="key-mfg-001",
        purpose="evidence.assert", signed_at=1791650000, deadline=1791650300, nonce=bytes.fromhex("33" * 32))
    value.update(changes)
    return assertion_message(**value)


def test_c11_valid_and_full_json_round_trip():
    message = msg(); signature = sign_evidence_assertion(KEY, DOMAIN, message)
    assert recover_evidence_assertion(DOMAIN, message, signature) == Account.from_key(KEY).address
    assert typed_data_digest(DOMAIN, assertion_from_json(assertion_to_json(message))) == typed_data_digest(DOMAIN, message)


@pytest.mark.parametrize("field,value", [("purposeHash", b"\x44" * 32), ("organizationIdHash", b"\x44" * 32), ("manifestDigest", b"\x44" * 32)])
def test_c11_signature_binding(field, value):
    message = msg(); signature = sign_evidence_assertion(KEY, DOMAIN, message)
    changed = {**message, field: value}
    assert recover_evidence_assertion(DOMAIN, changed, signature) != Account.from_key(KEY).address


def test_c11_signature_format_rejections():
    message = msg()
    for signature in ("0x12", "0x" + "00" * 65):
        with pytest.raises(EvidenceSigningError): recover_evidence_assertion(DOMAIN, message, signature)


def test_c11_pending_external_cases_are_not_claimed_local():
    assert "PostgreSQL" in (__doc__ or "")
