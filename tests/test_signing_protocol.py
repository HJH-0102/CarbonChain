from decimal import Decimal

import pytest
from eth_account import Account

from signing_protocol import (
    SigningProtocolError, canonical_json, operation_typed_data,
    recover_typed_data, sha256_digest, sign_typed_data,
)


CONTRACT = "0x0000000000000000000000000000000000000123"


def payload():
    return {
        "organization_id": "ORG-MFG-001", "signer_key_id": "key-2026-01",
        "operation_id": "op-0001", "passport_id": "BAT-001", "event_type": "passport.stage",
        "counterparty_organization_id": "",
        "previous_state": "manufactured", "next_state": "in_transit", "expected_version": 7,
        "evidence_digest": sha256_digest({"mass_kg": Decimal("125.50"), "unit": "kg"}),
        "nonce": "nonce-0001", "issued_at": 1791648000, "deadline": 1791648300,
    }


def test_canonical_json_is_stable_and_rejects_floats():
    assert canonical_json({"b": 2, "a": "e\u0301"}) == canonical_json({"a": "é", "b": 2})
    with pytest.raises(SigningProtocolError, match="Floating point"):
        canonical_json({"value": 1.25})


def test_eip712_signature_recovers_only_for_exact_domain_and_message():
    account = Account.create()
    typed = operation_typed_data(chain_id=20261012, contract_address=CONTRACT, payload=payload())
    signature = sign_typed_data(account.key, typed)
    assert recover_typed_data(typed, signature) == account.address

    tampered = operation_typed_data(chain_id=20261012, contract_address=CONTRACT, payload={**payload(), "next_state": "recycled"})
    assert recover_typed_data(tampered, signature) != account.address
    wrong_chain = operation_typed_data(chain_id=20260722, contract_address=CONTRACT, payload=payload())
    assert recover_typed_data(wrong_chain, signature) != account.address


def test_signature_format_and_time_window_are_strict():
    typed = operation_typed_data(chain_id=20261012, contract_address=CONTRACT, payload=payload())
    with pytest.raises(SigningProtocolError, match="65 bytes"):
        recover_typed_data(typed, "0x1234")
    with pytest.raises(SigningProtocolError, match="deadline"):
        operation_typed_data(chain_id=20261012, contract_address=CONTRACT, payload={**payload(), "deadline": 1791647000})
