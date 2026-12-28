"""Business Evidence Profile validation above the frozen Evidence Protocol."""
from __future__ import annotations

import hashlib
import re
from typing import Any

from .canonicalization import canonical_bytes
from .errors import SchemaValidationError
from .normalization import normalize_protocol_value, normalize_timestamp, validate_digest, validate_evidence_path, validate_unit

PROFILE_DOMAIN = b"CarbonChain:EvidenceProfile:v1\x00"
_DYNAMIC_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:~-]{0,95}$")


def profile_digest(definition: dict[str, Any]) -> str:
    normalized = normalize_protocol_value(definition)
    return "sha256:" + hashlib.sha256(PROFILE_DOMAIN + canonical_bytes(normalized)).hexdigest()


def _segments(path: str) -> list[str]:
    validate_evidence_path(path)
    return path.split("/")[1:]


def _item_map(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    result = {}
    for item in items:
        path = validate_evidence_path(item.get("path"))
        if path in result:
            raise SchemaValidationError(f"duplicate profile evidence path: {path}")
        result[path] = item
    return result


class EvidenceProfileValidator:
    profile_id = ""

    def __init__(self, definition: dict[str, Any]):
        if definition.get("profile_id") != self.profile_id:
            raise SchemaValidationError("profile id does not match validator")
        self.definition = definition

    def validate_compatibility(self, schema_id: str, schema_version: str) -> None:
        if (schema_id, schema_version) != (self.definition.get("schema_id"), self.definition.get("schema_version")):
            raise SchemaValidationError(
                f"profile {self.profile_id}/{self.definition.get('profile_version')} "
                f"is incompatible with schema {schema_id}/{schema_version}"
            )

    def validate(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        self._validate_fixed(items)
        self._validate_types(items)
        self._validate_declared_collections(items)
        return items

    def _validate_types(self, items: list[dict[str, Any]]) -> None:
        paths = _item_map(items)
        for path in self.definition.get("timestamp_paths", []):
            if path in paths:
                value = paths[path]["item"].get("value")
                normalize_timestamp(value)
        for path in self.definition.get("digest_paths", []):
            if path in paths:
                value = paths[path]["item"].get("value")
                try:
                    validate_digest(value)
                except Exception as exc:
                    raise SchemaValidationError(f"invalid digest at {path}") from exc

    def _validate_fixed(self, items: list[dict[str, Any]]) -> None:
        paths = _item_map(items)
        required = set(self.definition.get("required_paths", []))
        required.update(self.definition.get("allowed_fixed_paths", []))
        prefixes = tuple(self.definition.get("allowed_dynamic_prefixes", []))
        for path in paths:
            if path not in required and prefixes and not any(path.startswith(prefix + "/") for prefix in prefixes):
                raise SchemaValidationError(f"unknown profile namespace: {path}")
        for path in self.definition.get("required_paths", []):
            if path not in paths:
                raise SchemaValidationError(f"profile required path missing: {path}")
        if "/profile/id" not in paths or paths["/profile/id"]["item"].get("value") != self.profile_id:
            raise SchemaValidationError("profile id item does not match selected profile")
        expected_version = self.definition.get("profile_version")
        if "/profile/version" not in paths or paths["/profile/version"]["item"].get("value") != expected_version:
            raise SchemaValidationError("profile version item does not match selected profile")
        if "/profile/digest" not in paths or paths["/profile/digest"]["item"].get("value") != profile_digest(self.definition):
            raise SchemaValidationError("profile digest item does not match selected profile")

    def _dynamic_path(self, path: str, namespace: str) -> list[str] | None:
        segments = _segments(path)
        prefix = namespace.strip("/").split("/")
        if segments[:len(prefix)] != prefix or len(segments) < len(prefix) + 2:
            return None
        identifier = segments[len(prefix)]
        if not _DYNAMIC_SEGMENT.fullmatch(identifier) or identifier != identifier.strip():
            raise SchemaValidationError(f"invalid dynamic identifier: {identifier}")
        return segments[len(prefix) + 1:]

    def _validate_collection(self, items, namespace: str, required_fields: set[str], units: dict[str, str | None]):
        seen: dict[str, set[str]] = {}
        for row in items:
            fields = self._dynamic_path(row["path"], namespace)
            if fields is None:
                continue
            identifier = _segments(row["path"])[len(namespace.split("/"))]
            field_name = "/".join(fields)
            if field_name not in units:
                raise SchemaValidationError(f"unknown dynamic field: {row['path']}")
            seen.setdefault(identifier, set()).add(field_name)
            item = row["item"]
            expected_unit = units[field_name]
            if expected_unit is not None and item.get("unit") != expected_unit:
                raise SchemaValidationError(f"wrong unit for {row['path']}")
        for identifier, fields in seen.items():
            missing = required_fields - fields
            if missing:
                raise SchemaValidationError(f"partial collection member {identifier}: {sorted(missing)}")

    def _validate_declared_collections(self, items: list[dict[str, Any]]) -> None:
        """Apply profile-declared collection rules without changing protocol schema semantics."""
        for collection in self.definition.get("dynamic_collections", {}).values():
            namespace = collection.get("namespace")
            fields = collection.get("fields", {})
            required = set(collection.get("required_fields", []))
            if not namespace or not fields:
                raise SchemaValidationError("invalid dynamic collection definition")
            seen: dict[str, set[str]] = {}
            for row in items:
                path = row["path"]
                dynamic_fields = self._dynamic_path(path, namespace)
                if dynamic_fields is None:
                    continue
                field_name = "/".join(dynamic_fields)
                if field_name not in fields:
                    raise SchemaValidationError(f"unknown dynamic field: {path}")
                identifier = _segments(path)[len(namespace.strip("/").split("/"))]
                seen.setdefault(identifier, set()).add(field_name)
                expected = fields[field_name]
                item = row["item"]
                if item.get("value_type") != expected.get("value_type"):
                    raise SchemaValidationError(f"wrong value type for {path}")
                expected_unit = expected.get("unit")
                if expected_unit is not None and item.get("unit") != expected_unit:
                    raise SchemaValidationError(f"wrong unit for {path}")
            for identifier, present in seen.items():
                missing = required - present
                if missing:
                    raise SchemaValidationError(f"partial collection member {identifier}: {sorted(missing)}")


class CarbonEvidenceProfileValidator(EvidenceProfileValidator):
    profile_id = "cc-carbon-profile"

    def validate(self, items):
        super().validate(items)
        paths = _item_map(items)
        if (self.definition.get("schema_id"), self.definition.get("schema_version")) == ("cc-carbon-evidence", "2"):
            if "/calculation/rule-set-digest" not in paths:
                raise SchemaValidationError("carbon rule-set digest is required")
            validate_digest(paths["/calculation/rule-set-digest"]["item"].get("value"))
        for path, row in paths.items():
            if (self.definition.get("schema_id"), self.definition.get("schema_version")) != ("cc-carbon-evidence", "2"):
                break
            if path.startswith("/activity/materials/") and path.endswith("/factor/id"):
                factor_id = row["item"].get("value")
                for field in ("value", "unit", "version"):
                    if f"/factors/{factor_id}/{field}" not in paths:
                        raise SchemaValidationError(f"incomplete factor snapshot: {factor_id}")
                if f"/factors/{factor_id}/value" not in paths:
                    raise SchemaValidationError(f"unknown factor reference: {factor_id}")
        for path in paths:
            if path.startswith("/activity/materials/") and path.endswith("/factor/value"):
                raise SchemaValidationError("factor snapshots must be referenced by factor/id")
        return items


class LifecycleEvidenceProfileValidator(EvidenceProfileValidator):
    profile_id = "cc-lifecycle-profile"

    def validate(self, items):
        super().validate(items)
        paths = _item_map(items)
        stage = paths.get("/lifecycle/stage", {}).get("item", {}).get("value")
        transfer = {"/responsibility/from-organization-id", "/responsibility/to-organization-id"}
        present = transfer & paths.keys()
        if stage == "responsibility.transfer" or present:
            if present != transfer:
                raise SchemaValidationError("responsibility transfer requires both organizations")
            from_org = paths["/responsibility/from-organization-id"]["item"].get("value")
            to_org = paths["/responsibility/to-organization-id"]["item"].get("value")
            responsible = paths["/responsibility/organization-id"]["item"].get("value")
            if from_org == to_org or responsible != from_org:
                raise SchemaValidationError("invalid responsibility transfer parties")
        return items


class CertificateEvidenceProfileValidator(EvidenceProfileValidator):
    profile_id = "cc-certificate-profile"

    def validate(self, items):
        super().validate(items)
        paths = _item_map(items)
        dates = {p for p in ("/certificate/issued-at", "/certificate/planned-issued-at") if p in paths}
        if len(dates) != 1:
            raise SchemaValidationError("exactly one certificate date is required")
        for path in ("/claims/carbon-intensity", "/claims/methodology-id",
                     "/claims/methodology-version", "/claims/conformity-status"):
            if path not in paths:
                raise SchemaValidationError(f"certificate claim missing: {path}")
        return items


_VALIDATORS = {
    CarbonEvidenceProfileValidator.profile_id: CarbonEvidenceProfileValidator,
    LifecycleEvidenceProfileValidator.profile_id: LifecycleEvidenceProfileValidator,
    CertificateEvidenceProfileValidator.profile_id: CertificateEvidenceProfileValidator,
}


def validate_profile_items(definition: dict[str, Any], items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    validator = _VALIDATORS.get(definition.get("profile_id"))
    if validator is None:
        raise SchemaValidationError("unsupported EvidenceProfile")
    return validator(definition).validate(items)


def profile_validator(definition: dict[str, Any]) -> EvidenceProfileValidator:
    validator_type = _VALIDATORS.get(definition.get("profile_id"))
    if validator_type is None:
        raise SchemaValidationError("unsupported EvidenceProfile")
    return validator_type(definition)
