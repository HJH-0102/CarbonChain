import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from eth_account import Account

from evidence.manifest import manifest_digest
from evidence.merkle import generate_inclusion_proof, leaf_hash
from zk_binding import ZKBindingError, scale_decimal_exact, validate_source_binding
from zk_poseidon import commitment
from zk_signer_endpoint import sign_request


ROOT = Path(__file__).resolve().parents[1]
SOURCE_BUNDLE = ROOT / "p5e-green-20261014" / "VerificationBundleV1-FULL.json"
if not SOURCE_BUNDLE.is_file():
    pytest.skip("private P5-E acceptance source is not part of the release candidate", allow_module_level=True)
FULL = json.loads(SOURCE_BUNDLE.read_text())
MANIFEST = FULL["manifest"]
ITEMS = sorted(FULL["evidenceItems"], key=lambda item: item["path"].encode())
LEAF = next(item for item in ITEMS if item["path"] == "/results/carbon-intensity")
INDEX = ITEMS.index(LEAF)
LEAF_HASH = "sha256:" + leaf_hash(LEAF["path"], LEAF["item"], LEAF["salt"]).hex()
AUDIT = generate_inclusion_proof(ITEMS, INDEX)
MANIFEST_DIGEST = manifest_digest(MANIFEST)
SALT_FIELD = int("11" * 31, 16)
SCALED_VALUE = int(scale_decimal_exact(LEAF["item"]["value"]))
COMMITMENT = commitment(MANIFEST_DIGEST, SCALED_VALUE, SALT_FIELD)


def request(**overrides):
    value = {
        "sourceEvidenceLeaf": json.loads(json.dumps(LEAF)),
        "sourceLeafHash": LEAF_HASH,
        "sourceLeafIndex": INDEX,
        "sourceTreeSize": len(ITEMS),
        "sourceAuditPath": AUDIT,
        "zkSaltField": SALT_FIELD,
        "manifest": json.loads(json.dumps(MANIFEST)),
        "manifestDigest": MANIFEST_DIGEST,
        "commitment": COMMITMENT,
        "policyDigest": "sha256:" + "ab" * 32,
        "attestationSetDigest": "0x" + "cd" * 32,
        "packageId": FULL["packageId"],
        "organizationId": "ORG-MANUFACTURER",
        "keyId": "manufacturer-final-49dc2241",
        "role": "business",
        "signedAt": 1791912248,
        "deadline": 1791912548,
        "nonce": "0x" + "ef" * 32,
    }
    value.update(overrides)
    return value


def test_genuine_leaf_and_matching_commitment_are_allowed():
    result = validate_source_binding(**{
        "source_evidence_leaf": LEAF, "source_leaf_hash": LEAF_HASH,
        "source_leaf_index": INDEX, "source_tree_size": len(ITEMS),
        "source_audit_path": AUDIT, "zk_salt_field": SALT_FIELD,
        "manifest": MANIFEST, "requested_commitment": COMMITMENT,
        "manifest_digest_value": MANIFEST_DIGEST, "commitment": commitment,
    })
    assert result.value_scaled == SCALED_VALUE
    assert result.public_membership()["sourceLeafIndex"] == 42


def test_modified_source_value_fails_leaf_hash():
    changed = json.loads(json.dumps(LEAF))
    changed["item"]["value"] = "21.697883"
    with pytest.raises(ZKBindingError, match="source leaf hash mismatch"):
        validate_source_binding(**{
            "source_evidence_leaf": changed, "source_leaf_hash": LEAF_HASH,
            "source_leaf_index": INDEX, "source_tree_size": len(ITEMS),
            "source_audit_path": AUDIT, "zk_salt_field": SALT_FIELD,
            "manifest": MANIFEST, "requested_commitment": COMMITMENT,
            "manifest_digest_value": MANIFEST_DIGEST, "commitment": commitment,
        })


def test_matching_leaf_with_different_commitment_is_rejected():
    with pytest.raises(ZKBindingError) as error:
        validate_source_binding(**{
            "source_evidence_leaf": LEAF, "source_leaf_hash": LEAF_HASH,
            "source_leaf_index": INDEX, "source_tree_size": len(ITEMS),
            "source_audit_path": AUDIT, "zk_salt_field": SALT_FIELD,
            "manifest": MANIFEST, "requested_commitment": COMMITMENT + 1,
            "manifest_digest_value": MANIFEST_DIGEST, "commitment": commitment,
        })
    assert error.value.code == "SOURCE_COMMITMENT_MISMATCH"


def test_modified_evidence_salt_fails_source_membership():
    changed = json.loads(json.dumps(LEAF))
    changed["salt"] = "A" * 43
    with pytest.raises(ZKBindingError):
        validate_source_binding(**{
            "source_evidence_leaf": changed, "source_leaf_hash": LEAF_HASH,
            "source_leaf_index": INDEX, "source_tree_size": len(ITEMS),
            "source_audit_path": AUDIT, "zk_salt_field": SALT_FIELD,
            "manifest": MANIFEST, "requested_commitment": COMMITMENT,
            "manifest_digest_value": MANIFEST_DIGEST, "commitment": commitment,
        })


@pytest.mark.parametrize("value", ["9.8765432", "1.0000000"])
def test_more_than_six_fractional_digits_is_rejected(value):
    with pytest.raises(ZKBindingError):
        scale_decimal_exact(value)


def test_business_key_can_sign_and_response_has_no_private_fields():
    account = Account.create()
    policy = SimpleNamespace(purpose="business", allowed_operations={"zk.compliance.bind"})
    response = sign_request(request=request(), policy=policy, private_key=account.key,
                            expected_policy_digest="sha256:" + "ab" * 32,
                            chain_id=20261012,
                            verifier_contract="0x" + "12" * 20, commitment=commitment)
    encoded = json.dumps(response)
    assert str(SCALED_VALUE) not in encoded
    assert LEAF["item"]["value"] not in encoded
    assert "sourceEvidenceLeaf" not in encoded
    assert "zkSaltField" not in encoded
    assert "salt" not in encoded.lower()


def test_certificate_issuer_is_forbidden():
    account = Account.create()
    policy = SimpleNamespace(purpose="certificate_issuer", allowed_operations={"zk.compliance.bind"})
    with pytest.raises(PermissionError):
        sign_request(request=request(role="certificate_issuer"), policy=policy,
                     private_key=account.key, expected_policy_digest="sha256:" + "ab" * 32,
                     chain_id=20261012, verifier_contract="0x" + "12" * 20,
                     commitment=commitment)
