"""Reusable frozen Carbon intensity ZK-B service.

The service loads the committed Evidence leaf, uses the repository's frozen
Circom/snarkjs artifacts, asks the isolated manufacturer signer for the
binding, and stores only public proof/result material in the existing
``zkp_proofs`` table.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from urllib.request import Request, urlopen

from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_utils import keccak
from sqlalchemy.orm import Session
from web3 import Web3

from config import CHAIN_V4_RELAYER_RPC_URLS, ZK_BINDING_CHAIN_ID, ZK_BINDING_POLICY_DIGEST, ZK_BINDING_VERIFIER
from models import ChainAnchor, ChainAnchorIntent, ChainReceipt, ChainTransaction, EvidenceAttestation, EvidenceItem, EvidencePackage, OrganizationSigningKey, ZkpProof
from evidence.merkle import encode_salt, generate_inclusion_proof, leaf_object, leaf_hash
from evidence.normalization import normalize_protocol_value
from evidence.verification_bundle import _protocol_item
from evidence.schema import schema_digest
from zk_binding import validate_source_binding, zk_binding_message, zk_binding_typed_data, scale_decimal_exact
from zk_poseidon import commitment

_SOURCE_ROOT = Path(__file__).resolve().parents[1]
# The release image flattens backend modules into /app, while source tests
# keep them under backend/. Resolve against whichever layout contains zk/.
ROOT = _SOURCE_ROOT if (_SOURCE_ROOT / "zk").is_dir() else Path(__file__).resolve().parent
PRODUCT_ARTIFACTS = ROOT / "zk" / "artifacts" / "product-setup-v2"
POLICY_PATH = Path(os.getenv("CARBONCHAIN_ZK_POLICY_FILE", str(ROOT / ".runtime" / "CarbonChainZKProductPolicyV2.json")))
WASM_PATH = PRODUCT_ARTIFACTS / "carbon_intensity_lte_v1_js" / "carbon_intensity_lte_v1.wasm"
ZKEY_PATH = PRODUCT_ARTIFACTS / "carbon_intensity_lte_v1_final.zkey"
VERIFICATION_KEY_PATH = PRODUCT_ARTIFACTS / "verification_key.json"
SNARKJS = ROOT / "zk" / "node_modules" / "snarkjs" / "build" / "cli.cjs"
CARBON_SCHEMA_DIGEST = "sha256:4c37700045a7e03fb6f14a5cb158b763f4e6d6cbf68dcff53f924c87a9f22aef"
VERIFY_ABI = [{"type": "function", "name": "verifyProof", "stateMutability": "view",
               "inputs": [{"name": "a", "type": "uint256[2]"},
                          {"name": "b", "type": "uint256[2][2]"},
                          {"name": "c", "type": "uint256[2]"},
                          {"name": "input", "type": "uint256[4]"}],
               "outputs": [{"name": "", "type": "bool"}]}]


def _confirmed_anchor(db: Session, package_id: str) -> bool:
    row = (db.query(ChainAnchor, ChainReceipt, ChainTransaction, ChainAnchorIntent)
           .join(ChainReceipt, ChainReceipt.transaction_id == ChainAnchor.transaction_id)
           .join(ChainTransaction, ChainTransaction.id == ChainReceipt.transaction_id)
           .join(ChainAnchorIntent, ChainAnchorIntent.id == ChainAnchor.intent_id)
           .filter(ChainAnchorIntent.package_id == package_id, ChainReceipt.receipt_status == 1,
                   ChainTransaction.status == "CONFIRMED")
           .one_or_none())
    return row is not None


def _public_leaf_rows(db: Session, package: EvidencePackage) -> list[dict]:
    rows = db.query(EvidenceItem).filter_by(package_id=package.package_id).all()
    result = []
    for row in rows:
        item = {"value_type": row.value_type, "value": None if row.value_is_null else row.value_text}
        if row.unit is not None:
            item["unit"] = row.unit
        item["provenance"] = row.provenance_json
        result.append(leaf_object(row.path, normalize_protocol_value(item), row.salt))
    return sorted(result, key=lambda value: value["path"].encode())


def _sign_binding(request: dict) -> dict:
    from config import SIGNER_ROUTE_CONFIG
    route_url, token = SIGNER_ROUTE_CONFIG.get("ORG-MANUFACTURER", ("", ""))
    if not route_url or not token:
        raise RuntimeError("manufacturer ZK signer route is not configured")
    body = json.dumps(request, separators=(",", ":")).encode()
    req = Request(route_url.rstrip("/") + "/v1/sign/zk-compliance-binding", data=body,
                  headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
    with urlopen(req, timeout=15) as response:
        return json.loads(response.read().decode())


def _validate_frozen_identity(package: EvidencePackage, policy: dict) -> None:
    schema = package.manifest_json.get("schema", {})
    if (schema.get("id"), str(schema.get("version")), schema.get("digest")) != (
        "cc-carbon-evidence", "2", CARBON_SCHEMA_DIGEST
    ):
        raise ValueError("Carbon Evidence schema identity is not the frozen v2 tuple")
    if policy.get("policyDigest") != ZK_BINDING_POLICY_DIGEST:
        raise ValueError("ZK policy digest does not match configured frozen policy")
    if policy.get("chainId") != ZK_BINDING_CHAIN_ID:
        raise ValueError("ZK chain identity does not match configured binding chain")
    if (policy.get("verifierContract") or "").lower() != (ZK_BINDING_VERIFIER or "").lower():
        raise ValueError("ZK verifier identity does not match configured frozen verifier")
    schema_file = json.loads((ROOT / "protocol/schemas/cc-carbon-evidence-v2.json").read_text(encoding="utf-8"))
    if schema_digest(schema_file) != CARBON_SCHEMA_DIGEST:
        raise ValueError("repository Carbon schema digest is not the frozen digest")


def _verify_binding(request: dict, response: dict, expected_signer: str) -> dict:
    signature = response.get("signature")
    message = response.get("message")
    if not signature or not isinstance(message, dict):
        raise ValueError("ZK signer returned incomplete binding")
    expected = zk_binding_message(
        manifest_digest_value=request["manifestDigest"],
        attestation_set_digest=request["attestationSetDigest"],
        package_id=request["packageId"], source_leaf_hash=request["sourceLeafHash"],
        source_leaf_index=request["sourceLeafIndex"], source_tree_size=request["sourceTreeSize"],
        policy_digest=request["policyDigest"], commitment_value=request["commitment"],
        organization_id=request["organizationId"], key_id=request["keyId"],
        signed_at=request["signedAt"], deadline=request["deadline"],
        nonce=bytes.fromhex(request["nonce"].removeprefix("0x")),
    )
    expected_public = {key: ("0x" + value.hex() if isinstance(value, bytes) else value)
                      for key, value in expected.items()}
    if message != expected_public:
        raise ValueError("ZK binding message differs from the frozen request snapshot")
    typed = zk_binding_typed_data(chain_id=ZK_BINDING_CHAIN_ID,
                                  verifier_contract=ZK_BINDING_VERIFIER,
                                  message=expected)
    recovered = Account.recover_message(encode_typed_data(full_message=typed), signature=signature)
    if recovered.lower() != expected_signer.lower():
        raise ValueError("ZK binding signature does not recover to the registered signer")
    if response.get("organizationId") != request["organizationId"] or response.get("keyId") != request["keyId"]:
        raise ValueError("ZK binding signer identity differs from the requested key")
    return {"organizationId": request["organizationId"], "keyId": request["keyId"],
            "signature": signature, "recoveredAddress": recovered, "purpose": "zk.compliance.bind"}


def _verify_onchain(proof: dict, public_signals: list[str]) -> list[dict]:
    if len(CHAIN_V4_RELAYER_RPC_URLS) != 4:
        raise ValueError("exactly four trusted RPCs are required for ZK verifyProof quorum")
    a = list(map(int, proof["pi_a"][:2]))
    b = [list(map(int, reversed(row))) for row in proof["pi_b"][:2]]
    c = list(map(int, proof["pi_c"][:2]))
    signals = list(map(int, public_signals))
    results = []
    for index, url in enumerate(CHAIN_V4_RELAYER_RPC_URLS, 1):
        try:
            web3 = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 15}))
            contract = web3.eth.contract(address=Web3.to_checksum_address(ZK_BINDING_VERIFIER), abi=VERIFY_ABI)
            value = bool(contract.functions.verifyProof(a, b, c, signals).call())
            results.append({"rpcIndex": index, "result": value})
        except Exception as exc:
            results.append({"rpcIndex": index, "result": False, "error": type(exc).__name__})
    if not all(item["result"] is True for item in results):
        raise ValueError("ZK verifyProof quorum is not 4/4")
    return results


def generate_carbon_intensity_lte25_proof(db: Session, package_id: str, *, output_dir: Path | None = None) -> dict:
    """Generate or reuse one public proof for a confirmed Carbon package."""
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    package = db.get(EvidencePackage, package_id)
    if not package or package.status != "FINALIZED" or package.manifest_json is None:
        raise ValueError("Carbon Evidence must be FINALIZED")
    for existing in db.query(ZkpProof).filter_by(battery_id=package.manifest_json["subject"]["id"]).all():
        data = existing.proof_data or {}
        if (data.get("packageId") == package_id and existing.verified
                and data.get("offchainVerification") == "VALID"
                and data.get("onchainVerification") == "VALID"
                and data.get("onchainVerifyProof", {}).get("quorum") == "4/4"
                and data.get("result") == "VALID_COMPLIANT"):
            return existing.proof_data
    _validate_frozen_identity(package, policy)
    if not _confirmed_anchor(db, package_id):
        raise ValueError("Carbon Evidence anchor is not CONFIRMED")
    leaves = _public_leaf_rows(db, package)
    target = next((item for item in leaves if item["path"] == policy["sourcePath"]), None)
    if not target:
        raise ValueError("Carbon Evidence source path is missing")
    value_scaled = scale_decimal_exact(target["item"]["value"])
    if value_scaled > policy["thresholdScaled"]:
        return {"result": "NOT_ELIGIBLE_FOR_LTE25_PROOF", "packageId": package_id, "valueScaled": value_scaled}
    if output_dir is None:
        output_dir = ROOT / ".runtime" / "zk-proofs"
    output_dir.mkdir(parents=True, exist_ok=True)
    source_hash = "sha256:" + leaf_hash(target["path"], target["item"], target["salt"]).hex()
    index = leaves.index(target)
    source_digest = "sha256:" + package.manifest_digest.hex()
    salt_field = int.from_bytes(secrets.token_bytes(31), "big")
    commitment_value = commitment(source_digest, value_scaled, salt_field)
    binding = validate_source_binding(
        source_evidence_leaf=target, source_leaf_hash=source_hash,
        source_leaf_index=index, source_tree_size=len(leaves),
        source_audit_path=generate_inclusion_proof(leaves, index), zk_salt_field=salt_field,
        manifest=package.manifest_json, requested_commitment=commitment_value,
        manifest_digest_value=source_digest, commitment=commitment,
    )
    manifest_int = int(package.manifest_digest.hex(), 16)
    input_data = {"commitment": str(commitment_value), "manifestHi128": str(manifest_int >> 128),
                  "manifestLo128": str(manifest_int & ((1 << 128) - 1)),
                  "thresholdScaled": str(policy["thresholdScaled"]), "valueScaled": str(value_scaled),
                  "saltField": str(salt_field)}
    with tempfile.TemporaryDirectory(prefix="carbonchain-zk-") as temp:
        temp_path = Path(temp)
        input_path = temp_path / "input.json"
        proof_path = temp_path / "proof.json"
        public_path = temp_path / "public.json"
        input_path.write_text(json.dumps(input_data), encoding="utf-8")
        subprocess.run(["node", str(SNARKJS), "groth16", "fullprove", str(input_path), str(WASM_PATH), str(ZKEY_PATH), str(proof_path), str(public_path)], check=True, capture_output=True, text=True, timeout=120)
        subprocess.run(["node", str(SNARKJS), "groth16", "verify", str(VERIFICATION_KEY_PATH), str(public_path), str(proof_path)], check=True, capture_output=True, text=True, timeout=60)
        proof = json.loads(proof_path.read_text(encoding="utf-8"))
        public_signals = json.loads(public_path.read_text(encoding="utf-8"))
    proof_bytes = json.dumps({"proof": proof, "publicSignals": public_signals}, sort_keys=True, separators=(",", ":")).encode()
    proof_hash = "sha256:" + hashlib.sha256(proof_bytes).hexdigest()
    now = int(time.time())
    nonce = secrets.token_bytes(32)
    key = (db.query(OrganizationSigningKey).filter_by(
        organization_id=package.origin_organization_id, key_role="business", status="ACTIVE"
    ).first())
    if not key:
        raise ValueError("manufacturer attestation is missing")
    request = {
        "organizationId": "ORG-MANUFACTURER", "keyId": key.key_id, "role": "business",
        "packageId": package_id, "manifestDigest": source_digest,
        "attestationSetDigest": "0x" + db.query(ChainAnchorIntent).filter_by(package_id=package_id).one().attestation_set_digest.hex(),
        "sourceEvidenceLeaf": target, "sourceLeafHash": source_hash, "sourceLeafIndex": index,
        "sourceTreeSize": len(leaves), "sourceAuditPath": generate_inclusion_proof(leaves, index),
        "zkSaltField": salt_field, "manifest": package.manifest_json, "commitment": commitment_value,
        "policyDigest": policy["policyDigest"], "signedAt": now, "deadline": now + 300,
        "nonce": "0x" + nonce.hex(),
    }
    key_address = key.address
    result = _sign_binding(request)
    binding_public = _verify_binding(request, result, key_address)
    onchain_results = _verify_onchain(proof, public_signals)
    public = {
        "packageId": package_id, "manifestDigest": source_digest,
        "attestationSetDigest": request["attestationSetDigest"], "predicateId": policy["predicateId"],
        "policyDigest": policy["policyDigest"], "commitment": str(commitment_value),
        "publicSignals": public_signals, "proofSha256": proof_hash,
        "binding": binding_public,
        "membership": binding.public_membership(), "offchainVerification": "VALID",
        "onchainVerification": "VALID",
        "onchainVerifyProof": {"quorum": "4/4", "results": onchain_results},
        "verifier": {"chainId": ZK_BINDING_CHAIN_ID, "address": ZK_BINDING_VERIFIER},
        "proofArtifactReference": "runtime://zk-proof/" + proof_hash,
        "result": "VALID_COMPLIANT",
    }
    if output_dir:
        (output_dir / (package_id + ".json")).write_text(json.dumps({"proof": proof, "public": public}, indent=2), encoding="utf-8")
    row = next((item for item in db.query(ZkpProof).filter_by(
        battery_id=package.manifest_json["subject"]["id"]).all()
                if (item.proof_data or {}).get("packageId") == package_id), None)
    if row is None:
        row = ZkpProof(battery_id=package.manifest_json["subject"]["id"], threshold_kg=25.0)
        db.add(row)
    row.commitment_hex = hex(commitment_value)
    row.proof_data = public
    row.verified = True
    db.commit()
    return public
