"""P5-A independent verifier artifacts and deterministic official vectors."""
from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from eth_account import Account
from jsonschema import Draft202012Validator

from backend.evidence.canonicalization import canonical_bytes
from backend.evidence.manifest import manifest_digest
from backend.evidence.merkle import generate_inclusion_proof, merkle_root
from backend.evidence.verification import verify_disclosure_integrity
from backend.signing.evidence_typed_data import (
    EvidenceDomain, assertion_from_manifest, assertion_to_json, digest_bytes,
    recover_evidence_assertion, text_hash, typed_data_digest, validate_public_key,
)
from phase4.attestation_set import attestation_set_digest, package_id_hash


ROOT = Path(__file__).resolve().parents[1]
VECTOR = json.loads((ROOT / "tests/vectors/phase5_verifier_v1_erratum2.json").read_text())


def _digest(prefix: str, value: dict) -> str:
    return "sha256:" + hashlib.sha256(prefix.encode() + b"\x00" + canonical_bytes(value)).hexdigest()


def _materialize():
    manifest = copy.deepcopy(VECTOR["conformanceManifest"])
    leaves = copy.deepcopy(VECTOR["conformanceLeaves"])
    profile = copy.deepcopy(VECTOR["trustProfile"])
    attestation = copy.deepcopy(VECTOR["attestation"])
    domain = EvidenceDomain(profile["eip712Domain"]["chainId"], profile["eip712Domain"]["verifyingContract"])
    message = assertion_from_manifest(
        manifest=manifest, manifest_digest=manifest_digest(manifest),
        organization_code=attestation["organizationCode"], key_id=attestation["keyId"],
        purpose=attestation["purpose"], signed_at=attestation["signedAt"],
        deadline=attestation["deadline"], nonce=attestation["nonce"],
    )
    attestation["assertion"] = assertion_to_json(message)
    attestation["assertionDigest"] = "0x" + typed_data_digest(domain, message).hex()
    common = {
        "protocol": "CarbonChain:VerificationBundle:v1", "bundleVersion": "1",
        "trustProfileDigest": profile["trustProfileDigest"], "packageId": manifest["package_id"],
        "packageIdHash": "0x" + package_id_hash(manifest["package_id"]).hex(),
        "evidenceVersion": manifest["evidence"]["version"], "manifest": manifest,
        "manifestDigest": manifest_digest(manifest), "attestations": [attestation],
        "attestationCount": 1,
    }
    assertion_digest = typed_data_digest(domain, message)
    signature = bytes.fromhex(attestation["signature"][2:])
    common["attestationSetDigest"] = "0x" + attestation_set_digest(
        package_id_hash(manifest["package_id"]), digest_bytes(common["manifestDigest"]),
        common["evidenceVersion"], [(assertion_digest, signature)]).hex()
    full = {**common, "bundleMode": "FULL", "evidenceItems": leaves}
    ordered = sorted(leaves, key=lambda item: item["path"].encode())
    selective = {**common, "bundleMode": "SELECTIVE", "disclosures": [{
        "path": ordered[0]["path"], "item": ordered[0]["item"], "salt": ordered[0]["salt"],
        "leafIndex": 0, "treeSize": len(ordered), "auditPath": generate_inclusion_proof(ordered, 0),
    }]}
    full["contentDigest"] = _digest("CarbonChain:VerificationBundle:v1", full)
    selective["contentDigest"] = _digest("CarbonChain:VerificationBundle:v1", selective)
    return profile, domain, message, full, selective, leaves


def _schema(name):
    return json.loads((ROOT / "schemas" / name).read_text())


def _assert_valid(instance, schema):
    Draft202012Validator(schema).validate(instance)


def _assert_invalid(instance, schema):
    assert list(Draft202012Validator(schema).iter_errors(instance))


def test_schema_documents_and_required_result_layers():
    trust = json.loads((ROOT / "schemas/verifier-trust-profile-v1.schema.json").read_text())
    bundle = json.loads((ROOT / "schemas/verification-bundle-v1.schema.json").read_text())
    result = json.loads((ROOT / "schemas/verification-result-v1.schema.json").read_text())
    assert trust["title"] == "VerifierTrustProfileV1"
    assert bundle["title"] == "VerificationBundleV1"
    assert result["title"] == "VerificationResultV1"
    assert set(result["properties"]["checks"]["required"]) == {
        "bundle", "manifest", "evidenceIntegrity", "attestations", "phase3Policy",
        "attestationSet", "chainIdentity", "anchor",
    }


def test_official_instances_validate_against_draft_2020_12_schemas():
    profile, _, _, full, selective, _ = _materialize()
    _assert_valid(profile, _schema("verifier-trust-profile-v1.schema.json"))
    bundle_schema = _schema("verification-bundle-v1.schema.json")
    _assert_valid(full, bundle_schema)
    _assert_valid(selective, bundle_schema)
    result = {"resultVersion": "1", "overall": "VALID", "failureCodes": [], "checks": {
        name: {"status": "PASS", "codes": []} for name in (
            "bundle", "manifest", "evidenceIntegrity", "attestations", "phase3Policy",
            "attestationSet", "chainIdentity", "anchor")}}
    _assert_valid(result, _schema("verification-result-v1.schema.json"))

    full_with_disclosure = copy.deepcopy(full)
    full_with_disclosure["disclosures"] = []
    _assert_invalid(full_with_disclosure, bundle_schema)
    selective_with_items = copy.deepcopy(selective)
    selective_with_items["evidenceItems"] = []
    _assert_invalid(selective_with_items, bundle_schema)
    missing_assertion = copy.deepcopy(full)
    del missing_assertion["attestations"][0]["assertion"]
    _assert_invalid(missing_assertion, bundle_schema)
    invalid_code = copy.deepcopy(result)
    invalid_code["failureCodes"] = ["NOT_A_FROZEN_CODE"]
    _assert_invalid(invalid_code, _schema("verification-result-v1.schema.json"))


def test_trust_profile_digest_is_deterministic_and_matches_vector():
    profile, *_ = _materialize()
    without = {key: value for key, value in profile.items() if key != "trustProfileDigest"}
    assert _digest("CarbonChain:VerifierTrustProfile:v1", without) == profile["trustProfileDigest"]
    assert profile["trustProfileDigest"] == VECTOR["trustProfile"]["trustProfileDigest"]
    assert _digest("CarbonChain:VerifierTrustProfile:v1", copy.deepcopy(without)) == profile["trustProfileDigest"]
    assert [entry["digest"] for entry in profile["acceptedSchemas"]] == [
        "sha256:4c37700045a7e03fb6f14a5cb158b763f4e6d6cbf68dcff53f924c87a9f22aef",
        "sha256:1bbce4ac0c5349bed58ebfe08c76b373d4c5eaeb9e806369939c82b5c7c4e917",
        "sha256:887f89a19997d9d4ac8b249d3986f68dcf97424b509f34f70e9d3af2e366da69"]
    assert [entry["digest"] for entry in profile["acceptedProfiles"]] == [
        "sha256:fdca985c516d1693215821668156aa3364c17ae8fd912453245960374454954d",
        "sha256:ef93e1d2d989055e7a95a9cdaf86de6a194c1388b48fdd14f1aa106008247ba6",
        "sha256:6a0579e67759edff2a51e4866f7a96cba13462ea48ac49b3b29b064fdf4b4975"]
    profile_leaf = next(leaf for leaf in VECTOR["conformanceLeaves"] if leaf["path"] == "/profile/digest")
    assert profile_leaf["item"]["value"] == "sha256:fdca985c516d1693215821668156aa3364c17ae8fd912453245960374454954d"
    assert profile["chain"]["validators"] == [
        "0x476c778ba9a343a21186653b3018fb4d0203c2ad",
        "0xa876b85ba7f38bff12a824b4c8578c124aec63fd",
        "0xb046a34eb5a961be28faa149f8e5dcd41d97e97b",
        "0xf22a5ff69076538aa15cdb39ee4e6f438c8603e3"]


def test_full_bundle_vector_reconstructs_frozen_manifest_and_merkle_root():
    _, _, _, bundle, _, leaves = _materialize()
    assert manifest_digest(bundle["manifest"]) == bundle["manifestDigest"]
    assert "sha256:" + merkle_root(leaves).hex() == bundle["manifest"]["merkle"]["root"]
    assert bundle["contentDigest"] == VECTOR["expected"]["fullContentDigest"]
    assert bundle["attestationSetDigest"] == VECTOR["expected"]["attestationSetDigest"]


def test_selective_bundle_vector_verifies_frozen_rfc6962_proof():
    _, _, _, _, bundle, _ = _materialize()
    disclosure = bundle["disclosures"][0]
    assert verify_disclosure_integrity({
        "manifest": bundle["manifest"], "disclosures": [{
            "path": disclosure["path"], "item": disclosure["item"], "salt": disclosure["salt"],
            "leaf_index": disclosure["leafIndex"], "tree_size": disclosure["treeSize"],
            "audit_path": disclosure["auditPath"],
        }]
    }, bundle["manifestDigest"])
    assert bundle["contentDigest"] == VECTOR["expected"]["selectiveContentDigest"]


def test_manifest_and_disclosure_mutations_fail_closed():
    _, _, _, _, bundle, _ = _materialize()
    assert manifest_digest({**bundle["manifest"], "package_id": "PKG-MUTATED"}) != bundle["manifestDigest"]
    assert VECTOR["mutations"]["expectedOutcomes"]["manifestDigestMismatch"] == "MANIFEST_DIGEST_MISMATCH"
    disclosure = bundle["disclosures"][0]
    for changed in (
        {**disclosure, "item": {**disclosure["item"], "value": VECTOR["mutations"]["disclosedValueMutation"]}},
        {**disclosure, "salt": VECTOR["mutations"]["saltMutation"]},
    ):
        assert not verify_disclosure_integrity({"manifest": bundle["manifest"], "disclosures": [{
            "path": changed["path"], "item": changed["item"], "salt": changed["salt"],
            "leaf_index": changed["leafIndex"], "tree_size": changed["treeSize"], "audit_path": changed["auditPath"],
        }]}, bundle["manifestDigest"])
    assert VECTOR["mutations"]["expectedOutcomes"]["disclosedValueMutation"] == "MERKLE_PROOF_INVALID"
    assert VECTOR["mutations"]["expectedOutcomes"]["saltMutation"] == "MERKLE_PROOF_INVALID"


def test_phase3_signature_key_time_role_and_domain_mutations():
    profile, domain, message, bundle, _, _ = _materialize()
    attestation = bundle["attestations"][0]
    expected_address = attestation["address"].lower()
    assert recover_evidence_assertion(domain, message, attestation["signature"]).lower() == expected_address
    try:
        signature_bytes = bytearray.fromhex(attestation["signature"][2:])
        signature_bytes[0] ^= 1
        recovered_mutation = recover_evidence_assertion(domain, message, "0x" + signature_bytes.hex()).lower()
    except Exception:
        recovered_mutation = None
    assert recovered_mutation != expected_address
    validate_public_key(bytes.fromhex(attestation["publicKey"][2:]), bytes.fromhex(attestation["address"][2:]))
    assert attestation["address"] != VECTOR["mutations"]["wrongKeyAddress"]
    valid_from = datetime.fromisoformat(attestation["validFrom"].replace("Z", "+00:00"))
    assert datetime.fromtimestamp(VECTOR["mutations"]["historicalInvalidSignedAt"], timezone.utc) < valid_from
    assert not (attestation["role"] == "business" and VECTOR["mutations"]["wrongPurpose"] in {"evidence.assert", "handover.offer", "handover.accept"})
    wrong_domain = EvidenceDomain(VECTOR["mutations"]["wrongDomainChainId"], domain.verifying_contract)
    assert recover_evidence_assertion(wrong_domain, message, attestation["signature"]).lower() != expected_address
    assert profile["eip712Domain"]["chainId"] == 20261012
    expected = VECTOR["mutations"]["expectedOutcomes"]
    assert expected["signatureMutation"] == "SIGNATURE_INVALID"
    assert expected["wrongKey"] == "SIGNER_KEY_UNKNOWN"
    assert expected["historicalInvalidSignedAt"] == "SIGNER_KEY_NOT_VALID_AT_SIGNED_AT"
    assert expected["wrongPurpose"] == "PURPOSE_ROLE_VIOLATION"
    assert expected["wrongTrustProfileDigest"] == "TRUST_PROFILE_MISMATCH"
    assert expected["wrongDomainChainId"] == "CHAIN_DOMAIN_MISMATCH"


def test_attestation_set_order_signature_and_closure_mutations():
    _, domain, message, bundle, _, _ = _materialize()
    attestation = bundle["attestations"][0]
    assertion_digest = typed_data_digest(domain, message)
    signature = bytes.fromhex(attestation["signature"][2:])
    package_hash = bytes.fromhex(bundle["packageIdHash"][2:])
    manifest_hash = digest_bytes(bundle["manifestDigest"])
    base = attestation_set_digest(package_hash, manifest_hash, 1, [(assertion_digest, signature)])
    mutated = bytes([signature[0] ^ 1]) + signature[1:]
    assert attestation_set_digest(package_hash, manifest_hash, 1, [(assertion_digest, signature)]) == base
    assert attestation_set_digest(package_hash, manifest_hash, 1, [(assertion_digest, mutated)]) != base
    assert VECTOR["mutations"]["incompleteClosure"] == []
    assert bundle["attestationCount"] != len(VECTOR["mutations"]["incompleteClosure"])
    vector = VECTOR["attestationSetVector"]
    pairs = [(bytes.fromhex(vector["A"][2:]), bytes.fromhex(vector["signatureA"][2:])),
             (bytes.fromhex(vector["B"][2:]), bytes.fromhex(vector["signatureB"][2:]))]
    ordered = attestation_set_digest(bytes.fromhex(vector["packageHash"][2:]), bytes.fromhex(vector["manifestDigest"][2:]), vector["evidenceVersion"], pairs)
    reversed_order = attestation_set_digest(bytes.fromhex(vector["packageHash"][2:]), bytes.fromhex(vector["manifestDigest"][2:]), vector["evidenceVersion"], list(reversed(pairs)))
    changed = (pairs[0][0], bytes([pairs[0][1][0] ^ 1]) + pairs[0][1][1:])
    assert ordered == reversed_order
    assert attestation_set_digest(bytes.fromhex(vector["packageHash"][2:]), bytes.fromhex(vector["manifestDigest"][2:]), vector["evidenceVersion"], [changed, pairs[1]]) != ordered
    assert VECTOR["mutations"]["expectedOutcomes"]["attestationSignatureMutation"] == "ATTESTATION_SET_MISMATCH"


def test_trust_profile_binding_and_policy_context_are_required():
    profile, _, _, bundle, _, _ = _materialize()
    assert bundle["trustProfileDigest"] == profile["trustProfileDigest"]
    assert bundle["trustProfileDigest"] != VECTOR["mutations"]["wrongTrustProfileDigest"]
    attestation = bundle["attestations"][0]
    assert attestation["organizationCode"] == "ORG-MANUFACTURER"
    assert attestation["purpose"] == "evidence.assert"
    assert attestation["role"] == "business"
    assert text_hash(attestation["organizationCode"]).hex() == profile["organizations"][0]["organizationIdHash"][2:]


def test_certificate_regulator_policy_uses_trusted_organization_type():
    vectors = VECTOR["policyVectors"]
    regulator = vectors["certificateIssueRegulator"]
    manufacturer = vectors["certificateIssueManufacturer"]
    assert regulator["organizationType"] == "regulator"
    assert regulator["keyRole"] == "certificate_issuer"
    assert regulator["purpose"] == "certificate.issue"
    assert regulator["expected"] == "ALLOWED"
    assert manufacturer["organizationType"] != "regulator"
    assert manufacturer["expected"] == "PURPOSE_ROLE_VIOLATION"
    trusted_types = {entry["organizationCode"]: entry["organizationType"] for entry in _materialize()[0]["organizations"]}
    assert trusted_types == {
        "ORG-MANUFACTURER": "manufacturer", "ORG-OPERATOR": "operator",
        "ORG-RECYCLER": "recycler", "ORG-REGULATOR": "regulator"}


def test_authoritative_production_organization_types_are_schema_bound():
    profile, *_ = _materialize()
    schema = _schema("verifier-trust-profile-v1.schema.json")
    for organization_type in ("supplier", "logistics", "second_life"):
        candidate = copy.deepcopy(profile)
        candidate["organizations"][0]["organizationType"] = organization_type
        _assert_valid(candidate, schema)
    unknown = copy.deepcopy(profile)
    unknown["organizations"][0]["organizationType"] = "invented_type"
    _assert_invalid(unknown, schema)
