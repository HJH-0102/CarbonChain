from __future__ import annotations

import hashlib
from typing import Any

from .canonicalization import canonical_bytes
from .errors import SchemaValidationError
from .normalization import decode_salt, validate_evidence_path, validate_unit

SCHEMA_DOMAIN = b"CarbonChain:EvidenceSchema:v1\x00"


def validate_schema_definition(schema: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(schema, dict) or not isinstance(schema.get("id"), str) or not isinstance(schema.get("version"), str):
        raise SchemaValidationError("schema requires id and version")
    paths = schema.get("paths")
    if not isinstance(paths, list) or not paths:
        raise SchemaValidationError("schema paths must be a non-empty list")
    seen = set()
    normalized = dict(schema)
    normalized_paths = []
    for definition in paths:
        if not isinstance(definition, dict):
            raise SchemaValidationError("path definition must be an object")
        path = validate_evidence_path(definition.get("path"))
        if path in seen:
            raise SchemaValidationError(f"duplicate schema path: {path}")
        seen.add(path)
        value_type = definition.get("value_type")
        if value_type not in {"decimal", "integer", "boolean", "string"}:
            raise SchemaValidationError("unsupported schema value_type")
        item = {"path": path, "required": bool(definition.get("required", False)), "value_type": value_type,
                "nullable": bool(definition.get("nullable", False))}
        if "canonical_unit" in definition and definition["canonical_unit"] is not None:
            item["canonical_unit"] = validate_unit(definition["canonical_unit"])
        normalized_paths.append(item)
    normalized["paths"] = sorted(normalized_paths, key=lambda item: item["path"].encode("utf-8"))
    normalized["allow_unknown_paths"] = bool(schema.get("allow_unknown_paths", False))
    return normalized


def schema_digest(schema: dict[str, Any]) -> str:
    normalized = validate_schema_definition(schema)
    return "sha256:" + hashlib.sha256(SCHEMA_DOMAIN + canonical_bytes(normalized)).hexdigest()


def validate_evidence_items(items: list[dict[str, Any]], schema: dict[str, Any]) -> list[dict[str, Any]]:
    normalized_schema = validate_schema_definition(schema)
    definitions = {item["path"]: item for item in normalized_schema["paths"]}
    seen = set()
    salts = set()
    normalized_items = []
    for evidence in items:
        if not isinstance(evidence, dict) or "path" not in evidence or "item" not in evidence:
            raise SchemaValidationError("evidence item requires path and item")
        path = validate_evidence_path(evidence["path"])
        if path in seen:
            raise SchemaValidationError(f"duplicate evidence path: {path}")
        seen.add(path)
        try:
            salt_bytes = decode_salt(evidence.get("salt"))
        except Exception as exc:
            raise SchemaValidationError("invalid evidence salt") from exc
        if salt_bytes in salts:
            raise SchemaValidationError("salt reuse is forbidden within an evidence package")
        salts.add(salt_bytes)
        definition = definitions.get(path)
        if definition is None and not normalized_schema["allow_unknown_paths"]:
            raise SchemaValidationError(f"unknown evidence path: {path}")
        item = evidence["item"]
        if not isinstance(item, dict) or item.get("value_type") not in {"decimal", "integer", "boolean", "string"}:
            raise SchemaValidationError("invalid evidence item")
        if not isinstance(item.get("provenance"), dict):
            raise SchemaValidationError("EvidenceItem provenance is required")
        if definition and item["value_type"] != definition["value_type"]:
            raise SchemaValidationError(f"wrong value_type for {path}")
        if item.get("value") is None and not (definition and definition["nullable"]):
            raise SchemaValidationError(f"null is forbidden for {path}")
        if definition and definition.get("canonical_unit") and item.get("unit") != definition["canonical_unit"]:
            raise SchemaValidationError(f"wrong unit for {path}")
        normalized_items.append({"path": path, "item": item})
    missing = [path for path, definition in definitions.items() if definition["required"] and path not in seen]
    if missing:
        raise SchemaValidationError("missing required paths: " + ", ".join(sorted(missing)))
    return normalized_items
