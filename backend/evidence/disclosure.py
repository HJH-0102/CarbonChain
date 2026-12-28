from __future__ import annotations

from typing import Any

from .errors import EvidenceProtocolError
from .manifest import validate_manifest
from .merkle import generate_inclusion_proof, merkle_root
from .normalization import validate_evidence_path


def build_disclosure(manifest: dict[str, Any], requested_paths: list[str], evidence_items: list[dict[str, Any]]) -> dict[str, Any]:
    validate_manifest(manifest)
    ordered = sorted(evidence_items, key=lambda item: validate_evidence_path(item["path"]).encode("utf-8"))
    if len(ordered) != manifest["merkle"]["leaf_count"] or "sha256:" + merkle_root(ordered).hex() != manifest["merkle"]["root"]:
        raise EvidenceProtocolError("evidence does not match manifest root")
    by_path = {item["path"]: (index, item) for index, item in enumerate(ordered)}
    disclosures = []
    for path in requested_paths:
        if path not in by_path:
            raise EvidenceProtocolError(f"requested path is not disclosed: {path}")
        index, item = by_path[path]
        disclosures.append({"path": path, "item": item["item"], "salt": item["salt"], "leaf_index": index,
                            "tree_size": len(ordered), "audit_path": generate_inclusion_proof(ordered, index)})
    return {"protocol": "cc-evidence-disclosure", "version": "1", "manifest": manifest, "disclosures": disclosures}
