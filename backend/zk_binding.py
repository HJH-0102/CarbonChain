"""Confidential source-to-commitment validation for ZK-B.

This module is deliberately independent of the frozen Phase3 EvidenceAssertion
implementation.  It accepts private validation material, validates it before
any caller may construct a public ZKComplianceBindingV1 attestation, and never
returns or persists the private leaf/value/salts.
"""
from __future__ import annotations

import re
import unicodedata
import time
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Callable

from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_utils import keccak

from evidence.canonicalization import canonical_bytes
from evidence.manifest import manifest_digest
from evidence.merkle import verify_inclusion_proof
from evidence.normalization import decode_salt, normalize_protocol_value

PATH = "/results/carbon-intensity"
UNIT = "kgCO2e/kWh"
SCALE = 1_000_000
MAX_UINT64 = (1 << 64) - 1
SOURCE_COMMITMENT_MISMATCH = "SOURCE_COMMITMENT_MISMATCH"
SOURCE_LEAF_INVALID = "SOURCE_LEAF_INVALID"

_SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")
_HEX32 = re.compile(r"^(?:0x)?[0-9a-fA-F]{64}$")


class ZKBindingError(ValueError):
    """A request failed confidential source binding validation."""

    def __init__(self, code: str, message: str | None = None):
        super().__init__(message or code)
        self.code = code


def scale_decimal_exact(value: str) -> int:
    """Scale a protocol decimal without float conversion or rounding."""
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        raise ZKBindingError(SOURCE_LEAF_INVALID, "decimal value is invalid")
    try:
        number = Decimal(value)
    except (InvalidOperation, ValueError) as exc:
        raise ZKBindingError(SOURCE_LEAF_INVALID, "decimal value is invalid") from exc
    if not number.is_finite() or number < 0:
        raise ZKBindingError(SOURCE_LEAF_INVALID, "decimal value must be non-negative")
    normalized = format(number, "f")
    whole, _, fraction = normalized.partition(".")
    if len(fraction) > 6 and any(fraction[6:]):
        raise ZKBindingError(SOURCE_LEAF_INVALID, "decimal has more than 6 fractional digits")
    # Trailing zeroes beyond the accepted precision are not an alternate value;
    # they are rejected to keep the source encoding exact and unambiguous.
    if len(fraction) > 6:
        raise ZKBindingError(SOURCE_LEAF_INVALID, "decimal has more than 6 fractional digits")
    scaled = int(whole or "0") * SCALE + int((fraction + "000000")[:6] or "0")
    if scaled > MAX_UINT64:
        raise ZKBindingError(SOURCE_LEAF_INVALID, "scaled value does not fit uint64")
    return scaled


def _validate_hash(value: str, name: str) -> None:
    valid = _SHA256.fullmatch(value or "") if value and value.startswith("sha256:") else _HEX32.fullmatch(value or "")
    if not valid:
        raise ZKBindingError(SOURCE_LEAF_INVALID, f"invalid {name}")


@dataclass(frozen=True)
class SourceBindingResult:
    """Public-safe result.  Private inputs are intentionally absent."""

    source_leaf_hash: str
    source_leaf_index: int
    source_tree_size: int
    value_scaled: int
    audit_path: tuple[str, ...]

    def public_membership(self) -> dict[str, Any]:
        return {
            "path": PATH,
            "sourceLeafHash": self.source_leaf_hash,
            "sourceLeafIndex": self.source_leaf_index,
            "sourceTreeSize": self.source_tree_size,
            "auditPath": list(self.audit_path),
        }


ZK_BINDING_FIELDS = [
    {"name": "sourceManifestDigest", "type": "bytes32"},
    {"name": "sourceAttestationSetDigest", "type": "bytes32"},
    {"name": "sourcePackageIdHash", "type": "bytes32"},
    {"name": "sourceLeafHash", "type": "bytes32"},
    {"name": "sourceLeafIndex", "type": "uint64"},
    {"name": "sourceTreeSize", "type": "uint64"},
    {"name": "sourcePathHash", "type": "bytes32"},
    {"name": "predicateIdHash", "type": "bytes32"},
    {"name": "policyDigest", "type": "bytes32"},
    {"name": "commitment", "type": "uint256"},
    {"name": "organizationIdHash", "type": "bytes32"},
    {"name": "keyIdHash", "type": "bytes32"},
    {"name": "purposeHash", "type": "bytes32"},
    {"name": "signedAt", "type": "uint64"},
    {"name": "deadline", "type": "uint64"},
    {"name": "nonce", "type": "bytes32"},
]


def _text_hash(value: str) -> bytes:
    return keccak(unicodedata.normalize("NFC", value).encode("utf-8"))


def _bytes32(value: str) -> bytes:
    raw = bytes.fromhex(value.removeprefix("0x").removeprefix("sha256:"))
    if len(raw) != 32:
        raise ZKBindingError(SOURCE_LEAF_INVALID, "invalid bytes32 binding field")
    return raw


def zk_binding_message(*, manifest_digest_value: str, attestation_set_digest: str,
                       package_id: str, source_leaf_hash: str, source_leaf_index: int,
                       source_tree_size: int, policy_digest: str, commitment_value: int,
                       organization_id: str, key_id: str, signed_at: int, deadline: int,
                       nonce: bytes) -> dict[str, Any]:
    if deadline <= signed_at or deadline - signed_at > 300:
        raise ZKBindingError(SOURCE_LEAF_INVALID, "invalid binding time window")
    if len(nonce) != 32:
        raise ZKBindingError(SOURCE_LEAF_INVALID, "nonce must be 32 bytes")
    return {
        "sourceManifestDigest": _bytes32(manifest_digest_value),
        "sourceAttestationSetDigest": _bytes32(attestation_set_digest),
        "sourcePackageIdHash": _text_hash(package_id),
        "sourceLeafHash": _bytes32(source_leaf_hash),
        "sourceLeafIndex": source_leaf_index,
        "sourceTreeSize": source_tree_size,
        "sourcePathHash": _text_hash(PATH),
        "predicateIdHash": _text_hash("CC-ZK-CARBON-INTENSITY-LTE-25-v1"),
        "policyDigest": _bytes32(policy_digest),
        "commitment": commitment_value,
        "organizationIdHash": _text_hash(organization_id),
        "keyIdHash": _text_hash(key_id),
        "purposeHash": _text_hash("zk.compliance.bind"),
        "signedAt": signed_at,
        "deadline": deadline,
        "nonce": nonce,
    }


def zk_binding_typed_data(*, chain_id: int, verifier_contract: str,
                          message: dict[str, Any]) -> dict[str, Any]:
    return {
        "types": {"EIP712Domain": [
            {"name": "name", "type": "string"},
            {"name": "version", "type": "string"},
            {"name": "chainId", "type": "uint256"},
            {"name": "verifyingContract", "type": "address"},
        ], "ZKComplianceBindingV1": ZK_BINDING_FIELDS},
        "primaryType": "ZKComplianceBindingV1",
        "domain": {"name": "CarbonChain ZK Compliance", "version": "1",
                   "chainId": chain_id, "verifyingContract": verifier_contract},
        "message": message,
    }


def sign_zk_binding(*, private_key: bytes, chain_id: int, verifier_contract: str,
                    message: dict[str, Any]) -> str:
    signed = Account.sign_message(
        encode_typed_data(full_message=zk_binding_typed_data(
            chain_id=chain_id, verifier_contract=verifier_contract, message=message)),
        private_key)
    return "0x" + signed.signature.hex()


def validate_source_binding(
    *,
    source_evidence_leaf: dict[str, Any],
    source_leaf_hash: str,
    source_leaf_index: int,
    source_tree_size: int,
    source_audit_path: list[str],
    zk_salt_field: int,
    manifest: dict[str, Any],
    requested_commitment: int,
    manifest_digest_value: str,
    commitment: Callable[[str, int, int], int],
) -> SourceBindingResult:
    """Validate the confidential leaf and its exact ZK commitment binding.

    ``commitment`` is injected so the frozen ZK-A Poseidon implementation is
    shared by the deployment runtime and deterministic tests without changing
    the old signer protocol.
    """
    _validate_hash(source_leaf_hash, "source_leaf_hash")
    _validate_hash(manifest_digest_value, "manifest_digest")
    if source_leaf_index < 0 or source_tree_size < 1 or source_leaf_index >= source_tree_size:
        raise ZKBindingError(SOURCE_LEAF_INVALID, "invalid Merkle position")
    if not isinstance(source_audit_path, list):
        raise ZKBindingError(SOURCE_LEAF_INVALID, "invalid audit path")
    if not isinstance(zk_salt_field, int) or not 0 <= zk_salt_field < (1 << 248):
        raise ZKBindingError(SOURCE_LEAF_INVALID, "invalid ZK salt field")
    if not isinstance(requested_commitment, int) or requested_commitment < 0:
        raise ZKBindingError(SOURCE_COMMITMENT_MISMATCH, "invalid commitment")

    leaf = normalize_protocol_value(source_evidence_leaf)
    if (
        leaf.get("protocol") != "cc-evidence-leaf"
        or leaf.get("version") != "1"
        or leaf.get("path") != PATH
        or not isinstance(leaf.get("item"), dict)
        or leaf["item"].get("value_type") != "decimal"
        or leaf["item"].get("unit") != UNIT
    ):
        raise ZKBindingError(SOURCE_LEAF_INVALID, "source leaf semantics are invalid")
    try:
        decode_salt(leaf["salt"])
        leaf_hash = "sha256:" + __import__("hashlib").sha256(
            b"\x00" + canonical_bytes(leaf)
        ).hexdigest()
    except Exception as exc:
        raise ZKBindingError(SOURCE_LEAF_INVALID, "source leaf canonicalization failed") from exc
    if leaf_hash != source_leaf_hash:
        raise ZKBindingError(SOURCE_LEAF_INVALID, "source leaf hash mismatch")
    try:
        if not verify_inclusion_proof(leaf, source_leaf_index, source_tree_size,
                                      source_audit_path, manifest["merkle"]["root"]):
            raise ZKBindingError(SOURCE_LEAF_INVALID, "source leaf membership failed")
        if manifest_digest(manifest) != manifest_digest_value:
            raise ZKBindingError(SOURCE_LEAF_INVALID, "manifest digest mismatch")
    except ZKBindingError:
        raise
    except Exception as exc:
        raise ZKBindingError(SOURCE_LEAF_INVALID, "source leaf membership failed") from exc

    value_scaled = scale_decimal_exact(leaf["item"]["value"])
    try:
        actual = commitment(manifest_digest_value, value_scaled, zk_salt_field)
    except Exception as exc:
        raise ZKBindingError(SOURCE_COMMITMENT_MISMATCH, "commitment recomputation failed") from exc
    if actual != requested_commitment:
        raise ZKBindingError(SOURCE_COMMITMENT_MISMATCH)
    return SourceBindingResult(leaf_hash, source_leaf_index, source_tree_size, value_scaled,
                               tuple(source_audit_path))
