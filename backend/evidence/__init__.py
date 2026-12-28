"""Pure Evidence Protocol v1 primitives.

This package deliberately has no database, web, signer, or blockchain dependency.
"""

from .canonicalization import canonical_bytes, canonical_text, digest_bytes, digest_text
from .disclosure import build_disclosure
from .errors import EvidenceProtocolError
from .manifest import manifest_digest, validate_manifest
from .merkle import generate_inclusion_proof, merkle_root, verify_inclusion_proof
from .normalization import normalize_protocol_value
from .schema import schema_digest, validate_evidence_items, validate_schema_definition

__all__ = [
    "EvidenceProtocolError",
    "build_disclosure",
    "canonical_bytes",
    "canonical_text",
    "digest_bytes",
    "digest_text",
    "generate_inclusion_proof",
    "manifest_digest",
    "merkle_root",
    "normalize_protocol_value",
    "schema_digest",
    "validate_evidence_items",
    "validate_schema_definition",
    "verify_inclusion_proof",
]
