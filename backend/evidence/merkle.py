from __future__ import annotations

import hashlib
from typing import Any

from .canonicalization import canonical_bytes
from .errors import InvalidSalt, MerkleProofError
from .normalization import decode_salt, normalize_protocol_value, validate_evidence_path

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def encode_salt(raw: bytes) -> str:
    import base64
    if len(raw) != 32:
        raise InvalidSalt("salt must be exactly 32 bytes")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def leaf_object(path: str, item: dict[str, Any], salt: str | bytes) -> dict[str, Any]:
    if isinstance(salt, bytes):
        salt_text = encode_salt(salt)
    else:
        decode_salt(salt)
        salt_text = salt
    if not isinstance(item, dict) or not isinstance(item.get("provenance"), dict):
        raise MerkleProofError("EvidenceItem provenance is required")
    return {"protocol": "cc-evidence-leaf", "version": "1", "path": validate_evidence_path(path),
            "item": item, "salt": salt_text}


def leaf_hash(path: str, item: dict[str, Any], salt: str | bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + canonical_bytes(leaf_object(path, item, salt))).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def _largest_power_less_than(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _root_hash(leaves: list[bytes]) -> bytes:
    if not leaves:
        raise MerkleProofError("empty Evidence tree is not supported")
    if len(leaves) == 1:
        return leaves[0]
    k = _largest_power_less_than(len(leaves))
    return _node_hash(_root_hash(leaves[:k]), _root_hash(leaves[k:]))


def _proof_hashes(leaves: list[bytes], index: int) -> list[bytes]:
    if len(leaves) <= 1:
        return []
    k = _largest_power_less_than(len(leaves))
    if index < k:
        return _proof_hashes(leaves[:k], index) + [_root_hash(leaves[k:])]
    return _proof_hashes(leaves[k:], index - k) + [_root_hash(leaves[:k])]


def _sorted_evidence(evidence_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(evidence_items, key=lambda value: validate_evidence_path(value["path"]).encode("utf-8"))


def merkle_root(evidence_items: list[dict[str, Any]]) -> bytes:
    sorted_items = _sorted_evidence(evidence_items)
    return _root_hash([leaf_hash(item["path"], item["item"], item["salt"]) for item in sorted_items])


def generate_inclusion_proof(evidence_items: list[dict[str, Any]], leaf_index: int) -> list[str]:
    sorted_items = _sorted_evidence(evidence_items)
    if not 0 <= leaf_index < len(sorted_items):
        raise MerkleProofError("leaf index out of range")
    leaves = [leaf_hash(item["path"], item["item"], item["salt"]) for item in sorted_items]
    return ["sha256:" + value.hex() for value in _proof_hashes(leaves, leaf_index)]


def verify_inclusion_proof(canonical_leaf: dict[str, Any], leaf_index: int, tree_size: int,
                           audit_path: list[str], expected_root: str) -> bool:
    if tree_size < 1 or leaf_index < 0 or leaf_index >= tree_size:
        raise MerkleProofError("invalid leaf index or tree size")
    if not expected_root.startswith("sha256:") or len(expected_root) != 71:
        raise MerkleProofError("invalid expected root")
    try:
        node = hashlib.sha256(LEAF_PREFIX + canonical_bytes(canonical_leaf)).digest()
        path = [bytes.fromhex(value[7:]) for value in audit_path]
    except Exception as exc:
        raise MerkleProofError("invalid audit path") from exc
    if any(len(value) != 32 for value in path):
        raise MerkleProofError("audit path hash must be 32 bytes")
    def climb(index: int, size: int, offset: int) -> tuple[bytes, int]:
        if size == 1:
            return node, offset
        split = _largest_power_less_than(size)
        if index < split:
            left, offset = climb(index, split, offset)
            if offset >= len(path):
                raise MerkleProofError("missing audit path sibling")
            return _node_hash(left, path[offset]), offset + 1
        right, offset = climb(index - split, size - split, offset)
        if offset >= len(path):
            raise MerkleProofError("missing audit path sibling")
        return _node_hash(path[offset], right), offset + 1

    calculated, consumed = climb(leaf_index, tree_size, 0)
    if consumed != len(path):
        raise MerkleProofError("extra audit path sibling")
    return "sha256:" + calculated.hex() == expected_root
