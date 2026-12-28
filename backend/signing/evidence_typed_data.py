"""Frozen EIP-712 EvidenceAssertion v1 implementation.

This module contains only deterministic encoding, signing and verification
helpers.  Production callers must provide a configured V4 domain; tests may
pass an explicitly marked test domain.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_utils import keccak, to_checksum_address
from eth_keys.constants import SECPK1_N
from eth_keys import keys

PROTOCOL = "cc-evidence-attestation-eip712-v1"
SCHEME = "eip712-secp256k1-v1"
DOMAIN_NAME = "CarbonChain Evidence Protocol"
DOMAIN_VERSION = "1"
MAX_S = SECPK1_N // 2
_HEX32 = re.compile(r"^[0-9a-f]{64}$")


class EvidenceSigningError(ValueError):
    pass


@dataclass(frozen=True)
class EvidenceDomain:
    chain_id: int
    verifying_contract: str
    test_only: bool = False

    def as_dict(self) -> dict[str, Any]:
        if self.chain_id <= 0:
            raise EvidenceSigningError("chainId must be positive")
        try:
            contract = to_checksum_address(self.verifying_contract)
        except ValueError as exc:
            raise EvidenceSigningError("invalid verifyingContract") from exc
        if int(contract, 16) == 0:
            raise EvidenceSigningError("verifyingContract must be non-zero")
        return {"name": DOMAIN_NAME, "version": DOMAIN_VERSION,
                "chainId": self.chain_id, "verifyingContract": contract}


def production_domain(chain_id: int | None, verifying_contract: str | None) -> EvidenceDomain:
    if chain_id is None or not verifying_contract:
        raise EvidenceSigningError("SIGNING_DOMAIN_NOT_CONFIGURED")
    return EvidenceDomain(chain_id, verifying_contract)


def nfc(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise EvidenceSigningError("identifier must be a non-empty string")
    return unicodedata.normalize("NFC", value)


def text_hash(value: str) -> bytes:
    return keccak(nfc(value).encode("utf-8"))


def digest_bytes(value: str | bytes) -> bytes:
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raw = bytes.fromhex(value[7:])
    else:
        raise EvidenceSigningError("manifest digest must be sha256:<hex>")
    if len(raw) != 32:
        raise EvidenceSigningError("digest must be 32 bytes")
    return raw


EVIDENCE_ASSERTION_FIELDS = [
    {"name": "manifestDigest", "type": "bytes32"},
    {"name": "packageIdHash", "type": "bytes32"},
    {"name": "subjectTypeHash", "type": "bytes32"},
    {"name": "subjectIdHash", "type": "bytes32"},
    {"name": "operationIdHash", "type": "bytes32"},
    {"name": "operationTypeHash", "type": "bytes32"},
    {"name": "evidenceVersion", "type": "uint256"},
    {"name": "organizationIdHash", "type": "bytes32"},
    {"name": "keyIdHash", "type": "bytes32"},
    {"name": "purposeHash", "type": "bytes32"},
    {"name": "signedAt", "type": "uint64"},
    {"name": "deadline", "type": "uint64"},
    {"name": "nonce", "type": "bytes32"},
]


def assertion_message(*, manifest_digest: str | bytes, package_id: str,
                      subject_type: str, subject_id: str, operation_id: str,
                      operation_type: str, evidence_version: int,
                      organization_code: str, key_id: str, purpose: str,
                      signed_at: int, deadline: int, nonce: bytes | str) -> dict[str, Any]:
    if deadline <= signed_at:
        raise EvidenceSigningError("deadline must be later than signed_at")
    if evidence_version < 1 or not isinstance(signed_at, int) or not isinstance(deadline, int):
        raise EvidenceSigningError("invalid assertion numeric fields")
    if isinstance(nonce, str):
        try:
            nonce = bytes.fromhex(nonce.removeprefix("0x"))
        except ValueError as exc:
            raise EvidenceSigningError("invalid nonce") from exc
    if len(nonce) != 32:
        raise EvidenceSigningError("nonce must be 32 bytes")
    return {
        "manifestDigest": digest_bytes(manifest_digest),
        "packageIdHash": text_hash(package_id),
        "subjectTypeHash": text_hash(subject_type),
        "subjectIdHash": text_hash(subject_id),
        "operationIdHash": text_hash(operation_id),
        "operationTypeHash": text_hash(operation_type),
        "evidenceVersion": evidence_version,
        "organizationIdHash": text_hash(organization_code),
        "keyIdHash": text_hash(key_id),
        "purposeHash": text_hash(purpose),
        "signedAt": signed_at,
        "deadline": deadline,
        "nonce": nonce,
    }


def assertion_from_manifest(*, manifest: dict[str, Any], manifest_digest: str | bytes,
                            organization_code: str, key_id: str, purpose: str,
                            signed_at: int, deadline: int, nonce: bytes | str) -> dict[str, Any]:
    """Build every assertion field from the immutable manifest and registry identity."""
    return assertion_message(
        manifest_digest=manifest_digest,
        package_id=manifest["package_id"],
        subject_type=manifest["subject"]["type"], subject_id=manifest["subject"]["id"],
        operation_id=manifest["operation"]["id"], operation_type=manifest["operation"]["type"],
        evidence_version=manifest["evidence"]["version"], organization_code=organization_code,
        key_id=key_id, purpose=purpose, signed_at=signed_at, deadline=deadline, nonce=nonce)


def typed_data(domain: EvidenceDomain, message: dict[str, Any]) -> dict[str, Any]:
    domain_data = domain.as_dict()
    return {"types": {"EIP712Domain": [
        {"name": "name", "type": "string"},
        {"name": "version", "type": "string"},
        {"name": "chainId", "type": "uint256"},
        {"name": "verifyingContract", "type": "address"},
    ], "EvidenceAssertion": EVIDENCE_ASSERTION_FIELDS},
        "primaryType": "EvidenceAssertion", "domain": domain_data, "message": message}


def encode_evidence_assertion(domain: EvidenceDomain, message: dict[str, Any]):
    return encode_typed_data(full_message=typed_data(domain, message))


def typed_data_digest(domain: EvidenceDomain, message: dict[str, Any]) -> bytes:
    signed = encode_evidence_assertion(domain, message)
    return keccak(b"\x19\x01" + signed.header + signed.body)


def _validate_signature(signature: bytes | str) -> bytes:
    raw = bytes.fromhex(signature.removeprefix("0x")) if isinstance(signature, str) else signature
    if len(raw) != 65:
        raise EvidenceSigningError("signature must be 65 bytes")
    r, s, v = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:64], "big"), raw[64]
    if not 0 < r < SECPK1_N or not 0 < s <= MAX_S or v not in (0, 1, 27, 28):
        raise EvidenceSigningError("invalid canonical secp256k1 signature")
    return raw


def public_key_bytes(private_key: str | bytes) -> bytes:
    return b"\x04" + Account.from_key(private_key)._key_obj.public_key.to_bytes()


def validate_public_key(public_key: bytes, ethereum_address: bytes) -> None:
    if len(public_key) != 65 or public_key[0] != 4:
        raise EvidenceSigningError("public key must be 65-byte SEC1 uncompressed")
    if len(ethereum_address) != 20:
        raise EvidenceSigningError("Ethereum address must be 20 bytes")
    try:
        derived = keys.PublicKey(public_key[1:]).to_canonical_address()
    except Exception as exc:
        raise EvidenceSigningError("invalid secp256k1 public key") from exc
    if derived != ethereum_address:
        raise EvidenceSigningError("public key does not match Ethereum address")


def assertion_to_json(message: dict[str, Any]) -> dict[str, Any]:
    result = {}
    for key, value in message.items():
        if isinstance(value, bytes):
            result[key] = "0x" + value.hex()
        else:
            result[key] = value
    return result


def assertion_from_json(message: dict[str, Any]) -> dict[str, Any]:
    result = dict(message)
    for key in ("manifestDigest", "packageIdHash", "subjectTypeHash", "subjectIdHash",
                "operationIdHash", "operationTypeHash", "organizationIdHash", "keyIdHash",
                "purposeHash", "nonce"):
        value = result.get(key)
        if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-f]{64}", value):
            raise EvidenceSigningError(f"invalid JSON bytes32 field: {key}")
        result[key] = bytes.fromhex(value[2:])
    for key in ("evidenceVersion", "signedAt", "deadline"):
        if not isinstance(result.get(key), int):
            raise EvidenceSigningError(f"invalid JSON integer field: {key}")
    return result


def sign_evidence_assertion(private_key: str | bytes, domain: EvidenceDomain,
                            message: dict[str, Any]) -> str:
    signed = Account.sign_message(encode_evidence_assertion(domain, message), private_key)
    raw = _validate_signature(signed.signature)
    return "0x" + raw.hex()


def recover_evidence_assertion(domain: EvidenceDomain, message: dict[str, Any],
                               signature: bytes | str) -> str:
    raw = _validate_signature(signature)
    return Account.recover_message(encode_evidence_assertion(domain, message), signature=raw)


def unix_seconds(now: datetime | None = None) -> int:
    value = now or datetime.now(timezone.utc)
    if value.tzinfo is None:
        raise EvidenceSigningError("signed_at must be timezone-aware")
    return int(value.timestamp())
