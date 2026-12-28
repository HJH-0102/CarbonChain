"""Independent AttestationSet v1 commitment implementation."""
from __future__ import annotations

import unicodedata
from dataclasses import dataclass

from eth_abi import encode
from eth_utils import keccak


LEAF_TYPE = "CarbonChainAttestationLeafV1(bytes32 assertionDigest,bytes32 signatureHash)"
SET_TYPE = "CarbonChainAttestationSetV1(bytes32 packageIdHash,bytes32 manifestDigest,uint64 evidenceVersion,uint32 attestationCount,bytes32 leavesHash)"
ATTESTATION_LEAF_TYPEHASH = keccak(text=LEAF_TYPE)
ATTESTATION_SET_TYPEHASH = keccak(text=SET_TYPE)


def _bytes32(value: bytes, name: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        raise ValueError(f"{name} must be exactly 32 bytes")
    return value


def _signature(value: bytes) -> bytes:
    if not isinstance(value, bytes) or len(value) != 65:
        raise ValueError("signature must be exactly 65 bytes")
    return value


def package_id_hash(package_id: str) -> bytes:
    if not isinstance(package_id, str):
        raise TypeError("package_id must be text")
    return keccak(unicodedata.normalize("NFC", package_id).encode("utf-8"))


def attestation_leaf(assertion_digest: bytes, signature: bytes) -> bytes:
    assertion_digest = _bytes32(assertion_digest, "assertion_digest")
    signature_hash = keccak(_signature(signature))
    return keccak(encode(["bytes32", "bytes32", "bytes32"],
                         [ATTESTATION_LEAF_TYPEHASH, assertion_digest, signature_hash]))


def attestation_set_digest(package_hash: bytes, manifest_digest: bytes,
                           evidence_version: int, signatures: list[tuple[bytes, bytes]]) -> bytes:
    package_hash = _bytes32(package_hash, "package_id_hash")
    manifest_digest = _bytes32(manifest_digest, "manifest_digest")
    if evidence_version < 1 or evidence_version >= 2**64:
        raise ValueError("evidence_version must fit uint64 and be non-zero")
    leaves = [attestation_leaf(assertion, signature) for assertion, signature in signatures]
    if not leaves or len(leaves) >= 2**32:
        raise ValueError("attestation set must contain 1..uint32.max leaves")
    if len(set(leaves)) != len(leaves):
        raise ValueError("duplicate attestation leaf")
    ordered = sorted(leaves)
    leaves_hash = keccak(b"".join(ordered))
    return keccak(encode(
        ["bytes32", "bytes32", "bytes32", "uint64", "uint32", "bytes32"],
        [ATTESTATION_SET_TYPEHASH, package_hash, manifest_digest,
         evidence_version, len(leaves), leaves_hash],
    ))


@dataclass(frozen=True)
class AttestationSetVector:
    package_id: str
    package_id_hash: bytes
    manifest_digest: bytes
    evidence_version: int
    attestations: tuple[tuple[bytes, bytes], ...]

    def digest(self) -> bytes:
        return attestation_set_digest(self.package_id_hash, self.manifest_digest,
                                      self.evidence_version, list(self.attestations))
