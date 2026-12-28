from __future__ import annotations

import hashlib
from typing import Any

from .canonicalization import canonical_bytes
from .errors import ManifestValidationError
from .normalization import validate_digest

MANIFEST_DOMAIN = b"CarbonChain:EvidenceManifest:v1\x00"


def validate_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise ManifestValidationError("manifest must be an object")
    required = {"protocol", "version", "package_id", "subject", "operation", "evidence", "schema",
                "canonicalization", "merkle", "prepared_at"}
    if set(manifest) != required:
        raise ManifestValidationError("manifest fields must exactly match v1 protocol")
    if manifest["protocol"] != "cc-evidence-manifest" or manifest["version"] != "1":
        raise ManifestValidationError("unsupported manifest protocol")
    if manifest["evidence"].get("version", 0) == 1:
        if manifest["evidence"].get("previous_manifest_digest") is not None:
            raise ManifestValidationError("version 1 previous digest must be null")
    elif manifest["evidence"].get("version", 0) > 1:
        if not manifest["evidence"].get("previous_manifest_digest"):
            raise ManifestValidationError("version greater than 1 requires previous digest")
        validate_digest(manifest["evidence"]["previous_manifest_digest"])
    else:
        raise ManifestValidationError("invalid evidence version")
    if manifest["canonicalization"].get("scheme") != "cc-evidence-c14n-v1":
        raise ManifestValidationError("unsupported canonicalization scheme")
    merkle = manifest["merkle"]
    if merkle.get("scheme") != "cc-merkle-rfc6962-v1" or merkle.get("hash_algorithm") != "sha-256":
        raise ManifestValidationError("unsupported merkle scheme")
    validate_digest(merkle.get("root"))
    if not isinstance(merkle.get("leaf_count"), int) or merkle["leaf_count"] < 1:
        raise ManifestValidationError("leaf_count must be positive")
    if not all(isinstance(manifest[key], dict) for key in ("subject", "operation", "evidence", "schema", "canonicalization", "merkle")):
        raise ManifestValidationError("manifest nested fields must be objects")
    return manifest


def manifest_digest(manifest: dict[str, Any]) -> str:
    normalized = validate_manifest(manifest)
    return "sha256:" + hashlib.sha256(MANIFEST_DOMAIN + canonical_bytes(normalized)).hexdigest()
