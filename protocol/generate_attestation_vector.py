"""Generate the deterministic Phase 3 TEST-ONLY attestation vector."""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / "backend"))
from eth_account import Account
from eth_utils import keccak
from signing.evidence_typed_data import EvidenceDomain, assertion_message, sign_evidence_assertion, typed_data_digest, encode_evidence_assertion

KEY = "0x" + "11" * 32  # TEST VECTOR ONLY. Never use for runtime provisioning.
DOMAIN = EvidenceDomain(31337, "0x0000000000000000000000000000000000000123", test_only=True)
RAW = {"manifest_digest": "sha256:" + "22" * 32, "package_id": "pkg-0001",
       "subject_type": "battery", "subject_id": "BAT-0001", "operation_id": "OP-0001",
       "operation_type": "carbon.calculation", "evidence_version": 1,
       "organization_code": "ORG-MANUFACTURER", "key_id": "key-mfg-001",
       "purpose": "evidence.assert", "signed_at": 1791650000, "deadline": 1791650300,
       "nonce": "33" * 32}
MESSAGE = assertion_message(**RAW)
SIGNATURE = sign_evidence_assertion(KEY, DOMAIN, MESSAGE)

def json_value(value):
    if isinstance(value, bytes):
        return "0x" + value.hex()
    if isinstance(value, dict):
        return {k: json_value(v) for k, v in value.items()}
    return value

vector = {"label": "TEST ONLY - NOT PRODUCTION DOMAIN", "protocol": "cc-evidence-attestation-eip712-v1",
          "domain": DOMAIN.as_dict(), "raw": {**RAW, "nonce": "0x" + RAW["nonce"]},
          "identifier_hashes": {k: "0x" + keccak(v.encode("utf-8")).hex() for k, v in {
              "package_id": RAW["package_id"], "subject_type": RAW["subject_type"], "subject_id": RAW["subject_id"],
              "operation_id": RAW["operation_id"], "operation_type": RAW["operation_type"],
              "organization_code": RAW["organization_code"], "key_id": RAW["key_id"], "purpose": RAW["purpose"]}.items()},
          "message": json_value(MESSAGE),
          "domain_separator": "0x" + encode_evidence_assertion(DOMAIN, MESSAGE).header.hex(),
          "struct_hash": "0x" + encode_evidence_assertion(DOMAIN, MESSAGE).body.hex(),
          "typed_data_digest": "0x" + typed_data_digest(DOMAIN, MESSAGE).hex(),
          "signature": SIGNATURE, "recovered_address": Account.from_key(KEY).address,
          "public_key": "0x04" + Account.from_key(KEY)._key_obj.public_key.to_bytes().hex()}
Path(__file__).parent.joinpath("test-vectors", "attestation-v1.json").write_text(
    json.dumps(vector, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
