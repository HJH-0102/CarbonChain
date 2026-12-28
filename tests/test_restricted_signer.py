import json
from pathlib import Path

import pytest
from eth_account import Account

from restricted_signer import RestrictedSigner, SigningPolicyError
from signing_protocol import sha256_digest


CONTRACT = "0x0000000000000000000000000000000000000123"


def build_signer(tmp_path: Path):
    account = Account.create()
    password = "test-only-password"
    (tmp_path / "key.json").write_text(json.dumps(Account.encrypt(account.key, password)), encoding="utf-8")
    (tmp_path / "key.pass").write_text(password, encoding="utf-8")
    (tmp_path / "policy.json").write_text(json.dumps({"version": 1, "keys": [{
        "organization_id": "ORG-A", "key_id": "business-a", "purpose": "business",
        "keystore": "key.json", "passphrase_file": "key.pass",
        "allowed_operations": ["passport.stage"],
    }]}), encoding="utf-8")
    return RestrictedSigner.from_file(tmp_path / "policy.json"), account


def payload():
    return {"organization_id": "ORG-A", "signer_key_id": "business-a", "operation_id": "op-1",
            "passport_id": "BAT-1", "event_type": "passport.stage", "previous_state": "a",
            "next_state": "b", "expected_version": 1, "evidence_digest": sha256_digest({"a": 1}),
            "nonce": "nonce-1", "issued_at": 1791648000, "deadline": 1791648300}


def test_restricted_signer_allows_only_bound_organization_action_and_key(tmp_path):
    signer, account = build_signer(tmp_path)
    result = signer.sign(kind="operation", organization_id="ORG-A", key_id="business-a",
                         chain_id=20261012, contract_address=CONTRACT, payload=payload())
    assert result["address"] == account.address
    with pytest.raises(SigningPolicyError, match="Payload organization"):
        signer.sign(kind="operation", organization_id="ORG-A", key_id="business-a", chain_id=20261012,
                    contract_address=CONTRACT, payload={**payload(), "organization_id": "ORG-B"})
    with pytest.raises(SigningPolicyError, match="not authorized"):
        signer.sign(kind="operation", organization_id="ORG-A", key_id="business-a", chain_id=20261012,
                    contract_address=CONTRACT, payload={**payload(), "event_type": "certificate.issue"})
