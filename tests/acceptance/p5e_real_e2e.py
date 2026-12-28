"""One-off P5-E verifier for saved real P5-D exports and live V4 RPCs.

This file intentionally imports no CarbonChain database/model/API/relayer or
bundle-export implementation. It is an acceptance harness only; it never
writes chain or application state.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from eth_utils import keccak
from jsonschema import Draft202012Validator
from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware

from backend.evidence.canonicalization import canonical_bytes
from backend.evidence.manifest import manifest_digest
from backend.evidence.schema import schema_digest
from backend.evidence.merkle import (
    leaf_hash,
    merkle_root,
    verify_inclusion_proof,
)
from backend.signing.evidence_typed_data import (
    EvidenceDomain,
    assertion_from_json,
    assertion_from_manifest,
    recover_evidence_assertion,
    text_hash,
    typed_data_digest,
    validate_public_key,
)
from phase4.attestation_set import attestation_set_digest, package_id_hash


ROOT = Path(__file__).resolve().parents[2]
PROFILE_DOMAIN = "CarbonChain:VerifierTrustProfile:v1"
BUNDLE_DOMAIN = "CarbonChain:VerificationBundle:v1"
FAILURE_ORDER = (
    "BUNDLE_MALFORMED", "TRUST_PROFILE_MISSING", "TRUST_PROFILE_MISMATCH",
    "MANIFEST_DIGEST_MISMATCH", "MERKLE_PROOF_INVALID", "ASSERTION_DIGEST_MISMATCH",
    "SIGNATURE_INVALID", "SIGNER_KEY_UNKNOWN", "SIGNER_KEY_NOT_VALID_AT_SIGNED_AT",
    "PURPOSE_ROLE_VIOLATION", "CLOSURE_POLICY_INCOMPLETE", "POLICY_CONTEXT_UNBOUND",
    "ATTESTATION_SET_MISMATCH", "CHAIN_UNAVAILABLE", "CHAIN_DOMAIN_MISMATCH",
    "CHAIN_INTEGRITY_FAULT", "ANCHOR_NOT_FOUND", "ANCHOR_MISMATCH",
)
ANCHOR_ABI = [{
    "inputs": [{"internalType": "bytes32", "name": "packageIdHash", "type": "bytes32"}],
    "name": "isAnchored", "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
    "stateMutability": "view", "type": "function",
}, {
    "inputs": [{"internalType": "bytes32", "name": "packageIdHash", "type": "bytes32"}],
    "name": "getAnchor", "outputs": [{"components": [
        {"name": "manifestDigest", "type": "bytes32"},
        {"name": "attestationSetDigest", "type": "bytes32"},
        {"name": "evidenceVersion", "type": "uint64"},
        {"name": "attestationCount", "type": "uint32"},
        {"name": "anchoredBlock", "type": "uint64"},
        {"name": "anchoredAt", "type": "uint64"},
        {"name": "writer", "type": "address"},
    ], "name": "", "type": "tuple"}],
    "stateMutability": "view", "type": "function",
}]


class InvalidBundle(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _digest(domain: str, value: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(
        domain.encode() + b"\x00" + canonical_bytes(value)
    ).hexdigest()


def _check(status: str, *codes: str) -> dict[str, Any]:
    return {"status": status, "codes": list(codes)}


def _result(overall: str, checks: dict[str, dict[str, Any]], codes: list[str]) -> dict[str, Any]:
    ordered = sorted(set(codes), key=FAILURE_ORDER.index)
    return {"resultVersion": "1", "overall": overall, "checks": checks, "failureCodes": ordered}


def _profile_digest(profile: dict[str, Any]) -> str:
    return _digest(PROFILE_DOMAIN, {k: v for k, v in profile.items() if k != "trustProfileDigest"})


def _bundle_digest(bundle: dict[str, Any]) -> str:
    return _digest(BUNDLE_DOMAIN, {k: v for k, v in bundle.items() if k != "contentDigest"})


def _instant(value: str | None) -> datetime | None:
    if value is None:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _key_valid_at(key: dict[str, Any], signed_at: int) -> bool:
    when = datetime.fromtimestamp(signed_at, timezone.utc)
    if key["status"] == "PENDING":
        return False
    activated = _instant(key.get("activatedAt"))
    valid_from = _instant(key.get("validFrom"))
    valid_until = _instant(key.get("validUntil"))
    revoked = _instant(key.get("revocationEffectiveAt"))
    return bool(
        activated and valid_from and activated <= when and valid_from <= when
        and (valid_until is None or when < valid_until)
        and (revoked is None or when < revoked)
    )


def _profile_maps(profile: dict[str, Any]):
    orgs = {row["organizationCode"]: row for row in profile["organizations"]}
    keys = {(row["organizationCode"], row["keyId"]): row for row in profile["signingKeys"]}
    return orgs, keys


def _verify_profile(profile: dict[str, Any], pinned: str) -> None:
    schema = json.loads((ROOT / "schemas/verifier-trust-profile-v1.schema.json").read_text())
    try:
        Draft202012Validator(schema).validate(profile)
    except Exception as exc:
        raise InvalidBundle("TRUST_PROFILE_MISMATCH") from exc
    if profile.get("trustProfileDigest") != pinned or _profile_digest(profile) != pinned:
        raise InvalidBundle("TRUST_PROFILE_MISMATCH")
    # Independent identity check against the authoritative Phase2 public files.
    expected_schemas = set()
    for family in ("carbon", "lifecycle", "certificate"):
        definition = json.loads((ROOT / "protocol/schemas" / f"cc-{family}-evidence-v2.json").read_text())
        expected_schemas.add((definition["id"], definition["version"], schema_digest(definition)))
    actual_schemas = [(row["schemaId"], row["schemaVersion"], row["digest"]) for row in profile["acceptedSchemas"]]
    if len(actual_schemas) != len(expected_schemas) or set(actual_schemas) != expected_schemas:
        raise InvalidBundle("TRUST_PROFILE_MISMATCH")
    chain = profile["chain"]
    chain_id = int(chain["chainId"])
    contract = chain["contractAddress"]
    if profile["eip712Domain"] != {
        "name": "CarbonChain Evidence Protocol", "version": "1",
        "chainId": chain_id, "verifyingContract": contract,
    }:
        raise InvalidBundle("TRUST_PROFILE_MISMATCH")
    if chain_id < 1 or not chain["validators"]:
        raise InvalidBundle("TRUST_PROFILE_MISMATCH")
    policy = profile.get("verificationPolicy")
    if policy and (
        policy["chainId"] != chain_id
        or policy["chainQuorum"] > len(chain["validators"])
        or policy["zkQuorum"] < 1
    ):
        raise InvalidBundle("TRUST_PROFILE_MISMATCH")
    orgs, keys = _profile_maps(profile)
    for code, organization in orgs.items():
        if organization["organizationIdHash"].lower() != "0x" + text_hash(code).hex():
            raise InvalidBundle("TRUST_PROFILE_MISMATCH")
    for key in keys.values():
        if key["organizationCode"] not in orgs:
            raise InvalidBundle("TRUST_PROFILE_MISMATCH")
        try:
            validate_public_key(bytes.fromhex(key["publicKey"][2:]), bytes.fromhex(key["address"][2:]))
        except Exception as exc:
            raise InvalidBundle("TRUST_PROFILE_MISMATCH") from exc


def _evidence_items(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    if bundle["bundleMode"] == "FULL":
        return bundle["evidenceItems"]
    return [{
        "protocol": "cc-evidence-leaf", "version": "1", "path": item["path"],
        "item": item["item"], "salt": item["salt"],
    } for item in bundle["disclosures"]]


def _verify_attestations(bundle: dict[str, Any], profile: dict[str, Any], orgs, keys):
    domain = EvidenceDomain(profile["chain"]["chainId"], profile["chain"]["contractAddress"])
    members = []
    for row in bundle["attestations"]:
        key = keys.get((row["organizationCode"], row["keyId"]))
        organization = orgs.get(row["organizationCode"])
        if not key or not organization:
            raise InvalidBundle("SIGNER_KEY_UNKNOWN")
        if row["role"] != key["role"] or row["publicKey"] != key["publicKey"]:
            raise InvalidBundle("POLICY_CONTEXT_UNBOUND")
        assertion = assertion_from_json(row["assertion"])
        expected = assertion_from_manifest(
            manifest=bundle["manifest"], manifest_digest=bundle["manifestDigest"],
            organization_code=row["organizationCode"], key_id=row["keyId"],
            purpose=row["purpose"], signed_at=row["signedAt"], deadline=row["deadline"],
            nonce=bytes.fromhex(row["nonce"][2:]),
        )
        if assertion != expected or "0x" + typed_data_digest(domain, assertion).hex() != row["assertionDigest"]:
            raise InvalidBundle("ASSERTION_DIGEST_MISMATCH")
        if not _key_valid_at(key, row["signedAt"]):
            raise InvalidBundle("SIGNER_KEY_NOT_VALID_AT_SIGNED_AT")
        if row["signedAt"] > row["deadline"]:
            raise InvalidBundle("ASSERTION_DIGEST_MISMATCH")
        try:
            recovered = recover_evidence_assertion(domain, assertion, row["signature"])
        except Exception as exc:
            raise InvalidBundle("SIGNATURE_INVALID") from exc
        if recovered.lower() != key["address"].lower():
            raise InvalidBundle("SIGNATURE_INVALID")
        members.append((bytes.fromhex(row["assertionDigest"][2:]), bytes.fromhex(row["signature"][2:])))
        if row["purpose"] == "certificate.issue":
            if organization["organizationType"] != "regulator" or key["role"] != "certificate_issuer":
                raise InvalidBundle("PURPOSE_ROLE_VIOLATION")
        elif key["role"] != "business" or row["purpose"] not in {"evidence.assert", "handover.offer", "handover.accept"}:
            raise InvalidBundle("PURPOSE_ROLE_VIOLATION")
    if bundle["attestationCount"] != len(bundle["attestations"]):
        raise InvalidBundle("CLOSURE_POLICY_INCOMPLETE")
    return members


def _verify_bundle(bundle, profile, pinned, mode):
    schema = json.loads((ROOT / "schemas/verification-bundle-v1.schema.json").read_text())
    Draft202012Validator(schema).validate(bundle)
    if bundle["bundleMode"] != mode or bundle["trustProfileDigest"] != pinned:
        raise InvalidBundle("TRUST_PROFILE_MISMATCH")
    if bundle["contentDigest"] != _bundle_digest(bundle):
        raise InvalidBundle("BUNDLE_MALFORMED")
    if bundle["manifestDigest"] != manifest_digest(bundle["manifest"]):
        raise InvalidBundle("MANIFEST_DIGEST_MISMATCH")
    if bundle["packageIdHash"].lower() != "0x" + package_id_hash(bundle["packageId"]).hex():
        raise InvalidBundle("BUNDLE_MALFORMED")
    if bundle["manifest"]["package_id"] != bundle["packageId"]:
        raise InvalidBundle("BUNDLE_MALFORMED")
    if bundle["evidenceVersion"] != bundle["manifest"]["evidence"]["version"]:
        raise InvalidBundle("BUNDLE_MALFORMED")
    identity = bundle["manifest"]["schema"]
    accepted = {(row["schemaId"], row["schemaVersion"], row["digest"]) for row in profile["acceptedSchemas"]}
    if (identity["id"], identity["version"], identity["digest"]) not in accepted:
        raise InvalidBundle("TRUST_PROFILE_MISMATCH")
    orgs, keys = _profile_maps(profile)
    members = _verify_attestations(bundle, profile, orgs, keys)
    set_digest = attestation_set_digest(
        package_id_hash(bundle["packageId"]), bytes.fromhex(bundle["manifestDigest"][7:]),
        bundle["evidenceVersion"], members,
    )
    if "0x" + set_digest.hex() != bundle["attestationSetDigest"]:
        raise InvalidBundle("ATTESTATION_SET_MISMATCH")
    if bundle["bundleMode"] == "FULL":
        leaves = sorted(bundle["evidenceItems"], key=lambda value: value["path"].encode())
        root = "sha256:" + merkle_root(leaves).hex()
        if root != bundle["manifest"]["merkle"]["root"]:
            raise InvalidBundle("MERKLE_PROOF_INVALID")
    else:
        for disclosure in bundle["disclosures"]:
            leaf = {"protocol": "cc-evidence-leaf", "version": "1", "path": disclosure["path"], "item": disclosure["item"], "salt": disclosure["salt"]}
            if disclosure["treeSize"] != bundle["manifest"]["merkle"]["leaf_count"] or not verify_inclusion_proof(
                leaf, disclosure["leafIndex"], disclosure["treeSize"], disclosure["auditPath"], bundle["manifest"]["merkle"]["root"]
            ):
                raise InvalidBundle("MERKLE_PROOF_INVALID")
    return members


def _rpc_identity(url: str, contract_address: str) -> dict[str, Any]:
    web3 = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 10}))
    web3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
    chain_id = int(web3.eth.chain_id)
    genesis = "0x" + bytes(web3.eth.get_block(0)["hash"]).hex()
    code_hash = "0x" + keccak(bytes(web3.eth.get_code(Web3.to_checksum_address(contract_address)))).hex()
    validators = web3.provider.make_request("qbft_getValidatorsByBlockNumber", ["latest"]).get("result", [])
    return {"chainId": chain_id, "genesisHash": genesis.lower(), "runtimeKeccak": code_hash.lower(), "validators": frozenset(value.lower() for value in validators)}


def _quorum(rpc_urls: list[str], profile: dict[str, Any], package_hash: bytes, expected_anchor: tuple):
    chain = profile["chain"]
    trusted = (
        int(chain["chainId"]), chain["genesisHash"].lower(),
        chain["runtimeKeccak"].lower(), frozenset(value.lower() for value in chain["validators"]),
    )
    observations = []
    for url in rpc_urls:
        try:
            observations.append((url, _rpc_identity(url, chain["contractAddress"])))
        except Exception:
            continue
    matching = [url for url, item in observations if (
        item["chainId"], item["genesisHash"], item["runtimeKeccak"], item["validators"]
    ) == trusted]
    chain_quorum = int(profile.get("verificationPolicy", {}).get("chainQuorum", 3))
    if len(matching) < chain_quorum:
        if len(observations) >= 3:
            raise InvalidBundle("CHAIN_DOMAIN_MISMATCH")
        raise InvalidBundle("CHAIN_UNAVAILABLE")
    contract_observations = []
    for url in matching:
        web3 = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 10}))
        contract = web3.eth.contract(address=Web3.to_checksum_address(chain["contractAddress"]), abi=ANCHOR_ABI)
        anchored = bool(contract.functions.isAnchored(package_hash).call())
        contract_observations.append((url, anchored, tuple(contract.functions.getAnchor(package_hash).call()) if anchored else None))
    if sum(item[1] for item in contract_observations) < chain_quorum:
        raise InvalidBundle("ANCHOR_NOT_FOUND")
    anchors = [item[2] for item in contract_observations if item[1]]
    if len({anchor[:4] for anchor in anchors}) != 1:
        raise InvalidBundle("CHAIN_INTEGRITY_FAULT")
    actual = tuple(anchors[0][:4])
    if actual != expected_anchor:
        raise InvalidBundle("ANCHOR_MISMATCH")
    return len(matching), sum(item[1] for item in contract_observations), actual


def verify_inputs(profile_path: Path, full_path: Path, selective_path: Path, pinned: str, rpc_urls: list[str] | None):
    profile = json.loads(profile_path.read_text())
    full = json.loads(full_path.read_text())
    selective = json.loads(selective_path.read_text())
    checks = {name: _check("PASS") for name in ("bundle", "manifest", "evidenceIntegrity", "attestations", "phase3Policy", "attestationSet", "chainIdentity", "anchor")}
    try:
        _verify_profile(profile, pinned)
        _verify_bundle(full, profile, pinned, "FULL")
        _verify_bundle(selective, profile, pinned, "SELECTIVE")
        expected = (bytes.fromhex(full["manifestDigest"][7:]), bytes.fromhex(full["attestationSetDigest"][2:]), full["evidenceVersion"], full["attestationCount"])
        if rpc_urls is None or len(rpc_urls) != 4:
            raise InvalidBundle("CHAIN_UNAVAILABLE")
        identity_quorum, anchor_quorum, _ = _quorum(rpc_urls, profile, bytes.fromhex(full["packageIdHash"][2:]), expected)
        checks["chainIdentity"] = _check("PASS")
        checks["anchor"] = _check("PASS")
        return _result("VALID", checks, []), {"identityQuorum": identity_quorum, "anchorQuorum": anchor_quorum}
    except InvalidBundle as exc:
        code = exc.code
        layer = "chainIdentity" if code.startswith("CHAIN_") else "anchor" if code.startswith("ANCHOR_") else "bundle"
        checks[layer] = _check("INDETERMINATE" if code in {"CHAIN_UNAVAILABLE", "CHAIN_INTEGRITY_FAULT"} else "FAIL", code)
        overall = "INDETERMINATE" if code in {"CHAIN_UNAVAILABLE", "CHAIN_INTEGRITY_FAULT", "POLICY_CONTEXT_UNBOUND"} else "INVALID"
        return _result(overall, checks, [code]), {"identityQuorum": 0, "anchorQuorum": 0}


def tamper_cases(full: dict[str, Any], selective: dict[str, Any], profile: dict[str, Any], pinned: str):
    cases = []
    value = copy.deepcopy(selective)
    value["disclosures"][0]["item"]["value"] = "P5-E-TAMPERED"
    value["contentDigest"] = _bundle_digest(value)
    try:
        _verify_bundle(value, profile, pinned, "SELECTIVE")
        cases.append({"name": "TAMPER_VALUE", "overall": "VALID", "codes": []})
    except InvalidBundle as exc:
        cases.append({"name": "TAMPER_VALUE", "overall": "INVALID", "codes": [exc.code]})
    signature = copy.deepcopy(full)
    raw = bytearray.fromhex(signature["attestations"][0]["signature"][2:])
    raw[0] ^= 1
    signature["attestations"][0]["signature"] = "0x" + bytes(raw).hex()
    signature["contentDigest"] = _bundle_digest(signature)
    try:
        _verify_bundle(signature, profile, pinned, "FULL")
        cases.append({"name": "TAMPER_SIGNATURE", "overall": "VALID", "codes": []})
    except InvalidBundle as exc:
        cases.append({"name": "TAMPER_SIGNATURE", "overall": "INVALID", "codes": [exc.code]})
    try:
        _verify_profile(profile, "sha256:" + "00" * 32)
        cases.append({"name": "TAMPER_TRUST_ROOT", "overall": "VALID", "codes": []})
    except InvalidBundle as exc:
        cases.append({"name": "TAMPER_TRUST_ROOT", "overall": "INVALID", "codes": [exc.code]})
    return cases


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--full", type=Path, required=True)
    parser.add_argument("--selective", type=Path, required=True)
    parser.add_argument("--pinned-digest", required=True)
    parser.add_argument("--rpc", action="append", dest="rpc_urls")
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--tamper-result", type=Path)
    args = parser.parse_args()
    try:
        result, quorum = verify_inputs(args.profile, args.full, args.selective, args.pinned_digest, args.rpc_urls)
    except Exception as exc:
        result = {"resultVersion": "1", "overall": "INDETERMINATE", "failureCodes": ["CHAIN_UNAVAILABLE"], "checks": {name: _check("INDETERMINATE", "CHAIN_UNAVAILABLE") for name in ("bundle", "manifest", "evidenceIntegrity", "attestations", "phase3Policy", "attestationSet", "chainIdentity", "anchor")}}
        quorum = {"identityQuorum": 0, "anchorQuorum": 0}
        print(f"acceptance verifier failed: {type(exc).__name__}: {exc}", file=sys.stderr)
    output = {**result, "quorum": quorum}
    args.result.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n")
    if args.tamper_result:
        profile = json.loads(args.profile.read_text())
        full = json.loads(args.full.read_text())
        selective = json.loads(args.selective.read_text())
        args.tamper_result.write_text(json.dumps(tamper_cases(full, selective, profile, args.pinned_digest), indent=2) + "\n")
    return 0 if result["overall"] == "VALID" else 3 if result["overall"] == "INDETERMINATE" else 2


if __name__ == "__main__":
    raise SystemExit(main())
