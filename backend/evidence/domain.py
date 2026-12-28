"""Database adapter for the frozen Evidence Protocol.

This module is intentionally separate from the protocol implementation and has
no HTTP, signer, or blockchain side effects.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from models import EvidenceItem, EvidencePackage, EvidenceProfile, EvidenceSchema, EvidenceSeries, User

from .canonicalization import canonical_bytes
from .errors import EvidenceProtocolError, ManifestValidationError, SchemaValidationError
from .manifest import manifest_digest, validate_manifest
from .merkle import encode_salt, leaf_hash, merkle_root
from .normalization import normalize_protocol_value
from .schema import schema_digest, validate_evidence_items, validate_schema_definition
from .profiles import profile_digest, profile_validator, validate_profile_items


def _utc_now_ms() -> datetime:
    now = datetime.now(timezone.utc)
    return now.replace(microsecond=(now.microsecond // 1000) * 1000)


def _digest_bytes(text: str) -> bytes:
    if not text.startswith("sha256:"):
        raise EvidenceProtocolError("expected sha256 digest")
    return bytes.fromhex(text[7:])


def _new_id() -> str:
    return str(uuid.uuid4())


def create_evidence_schema(db: Session, *, schema_id: str, schema_version: str,
                           definition: dict[str, Any], status: str = "DRAFT") -> EvidenceSchema:
    normalized = validate_schema_definition(definition)
    digest = _digest_bytes(schema_digest(normalized))
    existing = db.query(EvidenceSchema).filter_by(schema_id=schema_id, schema_version=schema_version).first()
    if existing:
        if existing.schema_digest != digest:
            raise SchemaValidationError("schema version already exists with a different digest")
        return existing
    schema = EvidenceSchema(id=_new_id(), schema_id=schema_id, schema_version=schema_version,
                            definition_json=normalized, schema_digest=digest, status=status)
    db.add(schema)
    db.flush()
    return schema


def create_evidence_profile(db: Session, *, profile_id: str, profile_version: str,
                            definition: dict[str, Any], status: str = "DRAFT") -> EvidenceProfile:
    if definition.get("profile_id") != profile_id or definition.get("profile_version") != profile_version:
        raise SchemaValidationError("profile identity does not match definition")
    if not isinstance(definition.get("schema_id"), str) or not isinstance(definition.get("schema_version"), str):
        raise SchemaValidationError("profile compatibility schema_id/schema_version are required")
    digest = _digest_bytes(profile_digest(definition))
    existing = db.query(EvidenceProfile).filter_by(profile_id=profile_id, profile_version=profile_version).first()
    if existing:
        if existing.profile_digest != digest:
            raise SchemaValidationError("profile version already exists with a different digest")
        return existing
    profile = EvidenceProfile(id=_new_id(), profile_id=profile_id, profile_version=profile_version,
                              schema_id=definition["schema_id"], schema_version=definition["schema_version"],
                              definition_json=definition, profile_digest=digest, status=status)
    db.add(profile)
    db.flush()
    return profile


def create_evidence_series(db: Session, *, subject_type: str, subject_id: str,
                           operation_id: str, operation_type: str,
                           created_by_user_id: int | None = None) -> EvidenceSeries:
    if created_by_user_id is not None:
        creator = db.get(User, created_by_user_id)
        if creator is None or not creator.organization_id:
            raise EvidenceProtocolError("Evidence creator must belong to an organization")
    existing = db.query(EvidenceSeries).filter_by(operation_id=operation_id).first()
    if existing:
        return existing
    series = EvidenceSeries(series_id=_new_id(), subject_type=subject_type, subject_id=subject_id,
                            operation_id=operation_id, operation_type=operation_type,
                            created_by_user_id=created_by_user_id)
    db.add(series)
    db.flush()
    return series


def create_evidence_package(db: Session, *, series_id: str, evidence_version: int,
                            schema_fk: str, created_by_user_id: int | None = None,
                            profile_fk: str | None = None,
                            previous_package_id: str | None = None,
                            previous_manifest_digest: bytes | None = None) -> EvidencePackage:
    if not db.get(EvidenceSeries, series_id):
        raise EvidenceProtocolError("EvidenceSeries does not exist")
    if not db.get(EvidenceSchema, schema_fk):
        raise EvidenceProtocolError("EvidenceSchema does not exist")
    schema = db.get(EvidenceSchema, schema_fk)
    profile = db.get(EvidenceProfile, profile_fk) if profile_fk is not None else None
    if int(schema.schema_version) >= 2 and profile is None:
        raise EvidenceProtocolError("production EvidencePackage requires an EvidenceProfile")
    if profile is not None:
        profile_validator(profile.definition_json).validate_compatibility(schema.schema_id, schema.schema_version)
    if evidence_version < 1:
        raise EvidenceProtocolError("evidence version must be positive")
    if evidence_version == 1 and (previous_package_id or previous_manifest_digest):
        raise EvidenceProtocolError("version 1 cannot reference a previous package")
    if evidence_version > 1 and (not previous_package_id or not previous_manifest_digest):
        raise EvidenceProtocolError("version greater than 1 requires previous package and manifest digest")
    if evidence_version > 1:
        previous = db.get(EvidencePackage, previous_package_id)
        if previous is None or previous.series_id != series_id or previous.evidence_version != evidence_version - 1:
            raise EvidenceProtocolError("previous package must be the immediately preceding version in the same series")
    creator = db.get(User, created_by_user_id) if created_by_user_id is not None else None
    if created_by_user_id is not None and (creator is None or not creator.organization_id):
        raise EvidenceProtocolError("production EvidencePackage requires creator organization")
    package = EvidencePackage(package_id=_new_id(), series_id=series_id, evidence_version=evidence_version,
                              previous_package_id=previous_package_id,
                              previous_manifest_digest=previous_manifest_digest,
                              evidence_schema_fk=schema_fk,
                              evidence_profile_fk=profile_fk,
                              origin_organization_id=creator.organization_id if creator else None,
                              canonicalization_scheme="cc-evidence-c14n-v1",
                              merkle_scheme="cc-merkle-rfc6962-v1",
                              created_by_user_id=created_by_user_id)
    db.add(package)
    db.flush()
    return package


def add_evidence_item(db: Session, *, package_id: str, path: str, value_type: str,
                      value_text: str | None, unit: str | None,
                      provenance: dict[str, Any], value_is_null: bool = False) -> EvidenceItem:
    package = db.get(EvidencePackage, package_id)
    if not package or package.status != "DRAFT":
        raise EvidenceProtocolError("EvidenceItem can only be added to a DRAFT package")
    if not isinstance(provenance, dict):
        raise SchemaValidationError("provenance is required")
    item = EvidenceItem(id=_new_id(), package_id=package_id, path=path, value_type=value_type,
                        value_text=value_text, value_is_null=value_is_null, unit=unit,
                        provenance_json=provenance)
    db.add(item)
    db.flush()
    return item


def _protocol_item(row: EvidenceItem) -> dict[str, Any]:
    if row.value_is_null:
        value: Any = None
    else:
        value = row.value_text
    item = {"value_type": row.value_type, "value": value}
    if row.unit is not None:
        item["unit"] = row.unit
    item["provenance"] = row.provenance_json
    return {"path": row.path, "item": item, "salt": encode_salt(row.salt) if row.salt else None}


def prepare_evidence_package(db: Session, package_id: str) -> EvidencePackage:
    """Atomically prepare a DRAFT package using only local DB and protocol code."""
    package = db.query(EvidencePackage).filter_by(package_id=package_id).with_for_update().one()
    if package.status == "PREPARED":
        return package
    if package.status != "DRAFT":
        raise EvidenceProtocolError(f"package cannot be prepared from {package.status}")
    try:
        schema = db.get(EvidenceSchema, package.evidence_schema_fk)
        if not schema or schema.status != "ACTIVE":
            raise SchemaValidationError("an ACTIVE EvidenceSchema is required")
        definition = validate_schema_definition(schema.definition_json)
        calculated_schema_digest = _digest_bytes(schema_digest(definition))
        if schema.schema_digest != calculated_schema_digest:
            raise SchemaValidationError("stored EvidenceSchema digest does not match definition_json")
        profile = db.get(EvidenceProfile, package.evidence_profile_fk) if package.evidence_profile_fk else None
        if int(schema.schema_version) >= 2 and (not profile or profile.status != "ACTIVE"):
            raise SchemaValidationError("an ACTIVE EvidenceProfile is required")
        if profile is not None:
            calculated_profile_digest = _digest_bytes(profile_digest(profile.definition_json))
            if profile.profile_digest != calculated_profile_digest:
                raise SchemaValidationError("stored EvidenceProfile digest does not match definition_json")
            profile_validator(profile.definition_json).validate_compatibility(schema.schema_id, schema.schema_version)
        rows = db.query(EvidenceItem).filter_by(package_id=package.package_id).all()
        if not rows:
            raise SchemaValidationError("EvidencePackage requires at least one item")
        evidence = [_protocol_item(row) for row in rows]
        if profile:
            validate_profile_items(profile.definition_json, evidence)
        # Profile validation is intentionally salt-independent. Generate the
        # cryptographic salts only after domain validation succeeds, then run
        # the frozen generic schema validator with complete protocol items.
        for row in rows:
            if row.salt is None:
                row.salt = __import__("secrets").token_bytes(32)
        evidence = [_protocol_item(row) for row in rows]
        validated = validate_evidence_items(evidence, definition)
        salts_by_path = {value["path"]: value["salt"] for value in evidence}
        ordered = sorted(
            [{**value, "salt": salts_by_path[value["path"]]} for value in validated],
            key=lambda value: value["path"].encode("utf-8"),
        )
        for index, value in enumerate(ordered):
            row = next(row for row in rows if row.path == value["path"])
            normalized_item = normalize_protocol_value(value["item"])
            row.value_type = normalized_item["value_type"]
            row.value_text = None if normalized_item.get("value") is None else str(normalized_item["value"])
            row.value_is_null = normalized_item.get("value") is None
            row.unit = normalized_item.get("unit")
            row.provenance_json = normalized_item["provenance"]
            row.leaf_index = index
            row.leaf_hash = leaf_hash(row.path, normalized_item, row.salt)
        root = merkle_root(ordered)
        series = db.get(EvidenceSeries, package.series_id)
        manifest = {
            "protocol": "cc-evidence-manifest", "version": "1", "package_id": package.package_id,
            "subject": {"type": series.subject_type, "id": series.subject_id},
            "operation": {"id": series.operation_id, "type": series.operation_type},
            "evidence": {"series_id": series.series_id, "version": package.evidence_version,
                          "previous_manifest_digest": None if package.previous_manifest_digest is None else "sha256:" + package.previous_manifest_digest.hex()},
            "schema": {"id": schema.schema_id, "version": schema.schema_version, "digest": "sha256:" + schema.schema_digest.hex()},
            "canonicalization": {"scheme": package.canonicalization_scheme},
            "merkle": {"scheme": package.merkle_scheme, "hash_algorithm": "sha-256",
                        "root": "sha256:" + root.hex(), "leaf_count": len(ordered)},
            "prepared_at": _utc_now_ms().isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        }
        validate_manifest(manifest)
        digest = _digest_bytes(manifest_digest(manifest))
        package.leaf_count = len(ordered)
        package.merkle_root = root
        package.manifest_json = manifest
        package.manifest_digest = digest
        package.prepared_at = _utc_now_ms()
        package.status = "PREPARED"
        db.commit()
        db.refresh(package)
        return package
    except Exception:
        db.rollback()
        raise
