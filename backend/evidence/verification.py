from __future__ import annotations

from typing import Any

from .canonicalization import digest_bytes
from .errors import EvidenceProtocolError
from .manifest import manifest_digest
from .merkle import leaf_object, verify_inclusion_proof


def verify_disclosure_integrity(disclosure: dict[str, Any], expected_manifest_digest: str | None = None) -> bool:
    manifest = disclosure.get("manifest")
    if not isinstance(manifest, dict):
        raise EvidenceProtocolError("disclosure manifest is required")
    actual_digest = manifest_digest(manifest)
    if expected_manifest_digest is not None and actual_digest != expected_manifest_digest:
        return False
    for entry in disclosure.get("disclosures", []):
        leaf = leaf_object(entry["path"], entry["item"], entry["salt"])
        if entry["tree_size"] != manifest["merkle"]["leaf_count"]:
            return False
        if not verify_inclusion_proof(leaf, entry["leaf_index"], entry["tree_size"], entry["audit_path"], manifest["merkle"]["root"]):
            return False
    return True
