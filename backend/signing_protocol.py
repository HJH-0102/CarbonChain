"""Versioned EIP-712 protocol for organization-authorized CarbonChain actions."""
from __future__ import annotations

import hashlib
import json
import math
import unicodedata
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any

from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_utils import keccak, to_checksum_address


DOMAIN_NAME = "CarbonChain"
DOMAIN_VERSION = "3"
PROTOCOL = "eip712-secp256k1-v1"
SCHEMA_VERSION = "cc-signing-2026-01"

OPERATION_FIELDS = [
    {"name": "organizationId", "type": "bytes32"},
    {"name": "signerKeyId", "type": "bytes32"},
    {"name": "operationId", "type": "bytes32"},
    {"name": "passportId", "type": "bytes32"},
    {"name": "counterpartyOrganizationId", "type": "bytes32"},
    {"name": "eventType", "type": "bytes32"},
    {"name": "previousState", "type": "bytes32"},
    {"name": "nextState", "type": "bytes32"},
    {"name": "expectedVersion", "type": "uint256"},
    {"name": "evidenceDigest", "type": "bytes32"},
    {"name": "schemaVersion", "type": "bytes32"},
    {"name": "nonce", "type": "bytes32"},
    {"name": "issuedAt", "type": "uint64"},
    {"name": "deadline", "type": "uint64"},
]

CERTIFICATE_FIELDS = [
    {"name": "certificateVersionId", "type": "bytes32"},
    {"name": "passportId", "type": "bytes32"},
    {"name": "revision", "type": "uint32"},
    {"name": "supersedes", "type": "bytes32"},
    {"name": "issuerOrganizationId", "type": "bytes32"},
    {"name": "signerKeyId", "type": "bytes32"},
    {"name": "claimsDigest", "type": "bytes32"},
    {"name": "pdfSha256", "type": "bytes32"},
    {"name": "methodologyDigest", "type": "bytes32"},
    {"name": "factorSetDigest", "type": "bytes32"},
    {"name": "calculationSnapshotDigest", "type": "bytes32"},
    {"name": "templateVersionDigest", "type": "bytes32"},
    {"name": "issuedAt", "type": "uint64"},
    {"name": "validFrom", "type": "uint64"},
    {"name": "validUntil", "type": "uint64"},
    {"name": "schemaVersion", "type": "bytes32"},
    {"name": "operationId", "type": "bytes32"},
    {"name": "nonce", "type": "bytes32"},
    {"name": "deadline", "type": "uint64"},
]


class SigningProtocolError(ValueError):
    pass


def _canonical_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, bool, int)):
        return unicodedata.normalize("NFC", value) if isinstance(value, str) else value
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise SigningProtocolError("Non-finite decimal values are forbidden")
        return format(value, "f")
    if isinstance(value, float):
        if not math.isfinite(value):
            raise SigningProtocolError("Non-finite floating point values are forbidden")
        raise SigningProtocolError("Floating point values must be converted to fixed decimal strings")
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise SigningProtocolError("Naive datetimes are forbidden")
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, list):
        return [_canonical_value(item) for item in value]
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise SigningProtocolError("Object keys must be strings")
        normalized = [(unicodedata.normalize("NFC", key), _canonical_value(item)) for key, item in value.items()]
        keys = [key for key, _ in normalized]
        if len(keys) != len(set(keys)):
            raise SigningProtocolError("Unicode normalization produced duplicate object keys")
        return {key: item for key, item in sorted(normalized)}
    raise SigningProtocolError(f"Unsupported canonical value type: {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """Return the strict UTF-8 JSON representation signed by this protocol."""
    return json.dumps(
        _canonical_value(value), ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    )


def sha256_digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def bytes32_text(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise SigningProtocolError("A non-empty string is required")
    return keccak(text=unicodedata.normalize("NFC", value))


def bytes32_hex(value: str) -> bytes:
    normalized = str(value).removeprefix("0x")
    if len(normalized) != 64:
        raise SigningProtocolError("Expected a 32-byte hexadecimal digest")
    try:
        return bytes.fromhex(normalized)
    except ValueError as exc:
        raise SigningProtocolError("Expected a hexadecimal digest") from exc


def domain(chain_id: int, contract_address: str) -> dict[str, Any]:
    if chain_id <= 0:
        raise SigningProtocolError("chain_id must be positive")
    return {
        "name": DOMAIN_NAME,
        "version": DOMAIN_VERSION,
        "chainId": chain_id,
        "verifyingContract": to_checksum_address(contract_address),
    }


def operation_typed_data(*, chain_id: int, contract_address: str, payload: dict[str, Any]) -> dict[str, Any]:
    required = {
        "organization_id", "signer_key_id", "operation_id", "passport_id", "event_type",
        "previous_state", "next_state", "expected_version", "evidence_digest", "nonce",
        "issued_at", "deadline",
    }
    missing = required.difference(payload)
    if missing:
        raise SigningProtocolError(f"Missing operation fields: {', '.join(sorted(missing))}")
    if int(payload["deadline"]) <= int(payload["issued_at"]):
        raise SigningProtocolError("deadline must be later than issued_at")
    message = {
        "organizationId": bytes32_text(payload["organization_id"]),
        "signerKeyId": bytes32_text(payload["signer_key_id"]),
        "operationId": bytes32_text(payload["operation_id"]),
        "passportId": bytes32_text(payload["passport_id"]),
        "counterpartyOrganizationId": bytes32_text(payload["counterparty_organization_id"]) if payload.get("counterparty_organization_id") else bytes(32),
        "eventType": bytes32_text(payload["event_type"]),
        "previousState": bytes32_text(payload["previous_state"]) if payload["previous_state"] else bytes(32),
        "nextState": bytes32_text(payload["next_state"]),
        "expectedVersion": int(payload["expected_version"]),
        "evidenceDigest": bytes32_hex(payload["evidence_digest"]),
        "schemaVersion": bytes32_text(payload.get("schema_version", SCHEMA_VERSION)),
        "nonce": bytes32_text(payload["nonce"]),
        "issuedAt": int(payload["issued_at"]),
        "deadline": int(payload["deadline"]),
    }
    return {
        "types": {"EIP712Domain": [
            {"name": "name", "type": "string"}, {"name": "version", "type": "string"},
            {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"},
        ], "OrganizationOperation": OPERATION_FIELDS},
        "primaryType": "OrganizationOperation",
        "domain": domain(chain_id, contract_address),
        "message": message,
    }


def certificate_typed_data(*, chain_id: int, contract_address: str, payload: dict[str, Any]) -> dict[str, Any]:
    required = {
        "certificate_version_id", "passport_id", "revision", "issuer_organization_id",
        "signer_key_id", "claims_digest", "pdf_sha256", "methodology_digest",
        "factor_set_digest", "calculation_snapshot_digest", "template_version_digest",
        "issued_at", "valid_from", "valid_until", "operation_id", "nonce", "deadline",
    }
    missing = required.difference(payload)
    if missing:
        raise SigningProtocolError(f"Missing certificate fields: {', '.join(sorted(missing))}")
    if int(payload["valid_until"]) <= int(payload["valid_from"]):
        raise SigningProtocolError("valid_until must be later than valid_from")
    if int(payload["deadline"]) <= int(payload["issued_at"]):
        raise SigningProtocolError("deadline must be later than issued_at")
    message = {
        "certificateVersionId": bytes32_text(payload["certificate_version_id"]),
        "passportId": bytes32_text(payload["passport_id"]),
        "revision": int(payload["revision"]),
        "supersedes": bytes32_text(payload["supersedes"]) if payload.get("supersedes") else bytes(32),
        "issuerOrganizationId": bytes32_text(payload["issuer_organization_id"]),
        "signerKeyId": bytes32_text(payload["signer_key_id"]),
        "claimsDigest": bytes32_hex(payload["claims_digest"]),
        "pdfSha256": bytes32_hex(payload["pdf_sha256"]),
        "methodologyDigest": bytes32_hex(payload["methodology_digest"]),
        "factorSetDigest": bytes32_hex(payload["factor_set_digest"]),
        "calculationSnapshotDigest": bytes32_hex(payload["calculation_snapshot_digest"]),
        "templateVersionDigest": bytes32_hex(payload["template_version_digest"]),
        "issuedAt": int(payload["issued_at"]),
        "validFrom": int(payload["valid_from"]),
        "validUntil": int(payload["valid_until"]),
        "schemaVersion": bytes32_text(payload.get("schema_version", SCHEMA_VERSION)),
        "operationId": bytes32_text(payload["operation_id"]),
        "nonce": bytes32_text(payload["nonce"]),
        "deadline": int(payload["deadline"]),
    }
    return {
        "types": {"EIP712Domain": [
            {"name": "name", "type": "string"}, {"name": "version", "type": "string"},
            {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"},
        ], "CertificateIssue": CERTIFICATE_FIELDS},
        "primaryType": "CertificateIssue",
        "domain": domain(chain_id, contract_address),
        "message": message,
    }


def sign_typed_data(private_key: str | bytes, typed_data: dict[str, Any]) -> str:
    signed = Account.sign_message(encode_typed_data(full_message=typed_data), private_key=private_key)
    return "0x" + signed.signature.hex()


def recover_typed_data(typed_data: dict[str, Any], signature: str) -> str:
    raw = bytes.fromhex(signature.removeprefix("0x"))
    if len(raw) != 65:
        raise SigningProtocolError("EIP-712 signatures must be 65 bytes")
    # Ethereum libraries and OpenZeppelin enforce canonical low-s signatures.
    s = int.from_bytes(raw[32:64], "big")
    if s > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0:
        raise SigningProtocolError("Non-canonical high-s signature")
    return Account.recover_message(encode_typed_data(full_message=typed_data), signature=raw)


def typed_data_for_json(typed_data: dict[str, Any]) -> dict[str, Any]:
    def convert(value):
        if isinstance(value, bytes):
            return "0x" + value.hex()
        if isinstance(value, dict):
            return {key: convert(item) for key, item in value.items()}
        if isinstance(value, list):
            return [convert(item) for item in value]
        return value
    return convert(typed_data)
