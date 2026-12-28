"""Persistence boundary for Phase 3 attestations and finalization."""
from __future__ import annotations

import uuid
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from models import (EvidenceAttestation, EvidenceAttestationRequirement, EvidenceItem,
                    EvidencePackage, EvidenceProfile, EvidenceSchema,
                    Organization, OrganizationSigningKey, OrganizationSigningKeyPurpose)
from .attestation_policy import resolve_requirements
from .profiles import profile_digest
from .schema import schema_digest, validate_schema_definition
from .errors import EvidenceProtocolError
from signing.evidence_typed_data import (EvidenceDomain, assertion_from_manifest,
    assertion_to_json, recover_evidence_assertion, typed_data_digest,
    validate_public_key)
from signing.key_lifecycle import key_valid_at
from .chain_intent_service import create_anchor_intent_for_finalization


@dataclass(frozen=True)
class EvidenceSigningSnapshot:
    requirement_id: str
    organization_id: str
    signing_key_id: str
    purpose: str
    manifest_digest: bytes
    signed_at: datetime
    deadline: datetime
    nonce: bytes
    domain: EvidenceDomain


def _digest_bytes(value: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", value): raise EvidenceProtocolError("invalid digest")
    raw = bytes.fromhex(value[7:])
    if len(raw) != 32: raise EvidenceProtocolError("invalid digest length")
    return raw


def materialize_requirements(db: Session, package_id: str) -> list[EvidenceAttestationRequirement]:
    package = db.query(EvidencePackage).filter_by(package_id=package_id).with_for_update().one()
    if package.status != "PREPARED": raise EvidenceProtocolError("attestation requires PREPARED package")
    schema = db.get(EvidenceSchema, package.evidence_schema_fk)
    profile = db.get(EvidenceProfile, package.evidence_profile_fk) if package.evidence_profile_fk else None
    if not schema or not profile or schema.status != "ACTIVE" or profile.status != "ACTIVE":
        raise EvidenceProtocolError("active schema and profile are required")
    if schema.schema_digest != _digest_bytes(schema_digest(validate_schema_definition(schema.definition_json))):
        raise EvidenceProtocolError("schema definition digest mismatch")
    if profile.profile_digest != _digest_bytes(profile_digest(profile.definition_json)):
        raise EvidenceProtocolError("profile definition digest mismatch")
    items = [{"path": row.path, "item": {"value": None if row.value_is_null else row.value_text}}
             for row in db.query(EvidenceItem).filter_by(package_id=package_id).all()]
    def resolve_code(code):
        row = db.get(Organization, code) or db.query(Organization).filter_by(code=code).one_or_none()
        if row is None:
            raise EvidenceProtocolError("committed organization code is not registered")
        return row.id
    regulator_organization_id = (
        resolve_code("ORG-REGULATOR")
        if schema.schema_id == "cc-certificate-evidence" else "ORG-REGULATOR"
    )
    specs = resolve_requirements(schema_id=schema.schema_id, origin_organization_id=package.origin_organization_id,
        evidence_items=items, resolve_organization=resolve_code,
        regulator_organization_id=regulator_organization_id)
    existing = db.query(EvidenceAttestationRequirement).filter_by(package_id=package_id).all()
    actual = {(r.organization_id, r.purpose, r.key_role) for r in existing}
    expected = {(r.organization_id, r.purpose, r.key_role) for r in specs}
    if actual and actual != expected: raise EvidenceProtocolError("materialized attestation policy mismatch")
    if not existing:
        for spec in specs:
            db.add(EvidenceAttestationRequirement(id=str(uuid.uuid4()), package_id=package_id,
                organization_id=spec.organization_id, purpose=spec.purpose, key_role=spec.key_role))
        db.flush()
        existing = db.query(EvidenceAttestationRequirement).filter_by(package_id=package_id).all()
    return existing


def accept_attestation(db: Session, *, package_id: str,
                       snapshot: EvidenceSigningSnapshot,
                       signature: str,
                       p4b_failpoint: str | None = None) -> EvidenceAttestation:
    package = db.query(EvidencePackage).filter_by(package_id=package_id).with_for_update().one()
    if package.status != "PREPARED": raise EvidenceProtocolError("package is not PREPARED")
    now = datetime.now(timezone.utc)
    if snapshot.deadline <= now:
        raise EvidenceProtocolError("attestation response expired")
    if package.manifest_digest != snapshot.manifest_digest: raise EvidenceProtocolError("manifest changed")
    requirements = materialize_requirements(db, package_id)
    requirement = db.get(EvidenceAttestationRequirement, snapshot.requirement_id)
    if not requirement or requirement.package_id != package_id or requirement.organization_id != snapshot.organization_id or requirement.purpose != snapshot.purpose:
        raise EvidenceProtocolError("attestation requirement mismatch")
    organization = db.get(Organization, requirement.organization_id)
    key = db.get(OrganizationSigningKey, snapshot.signing_key_id)
    if (not organization or organization.status != "ACTIVE" or not key or
            key.id != snapshot.signing_key_id or key.organization_id != requirement.organization_id or
            key.key_role != requirement.key_role):
        raise EvidenceProtocolError("signing key registry mismatch")
    if not db.query(OrganizationSigningKeyPurpose).filter_by(signing_key_id=key.id, purpose=requirement.purpose).first():
        raise EvidenceProtocolError("signing key purpose is not authorized")
    if snapshot.deadline <= snapshot.signed_at or snapshot.signed_at.tzinfo is None or snapshot.nonce is None or len(snapshot.nonce) != 32:
        raise EvidenceProtocolError("invalid signing snapshot")
    if not key_valid_at(key, snapshot.signed_at): raise EvidenceProtocolError("key is not historically valid")
    try:
        validate_public_key(key.public_key, key.ethereum_address)
        manifest = package.manifest_json
        assertion = assertion_from_manifest(manifest=manifest, manifest_digest="sha256:" + package.manifest_digest.hex(),
            organization_code=organization.code, key_id=key.key_id, purpose=requirement.purpose,
            signed_at=int(snapshot.signed_at.timestamp()), deadline=int(snapshot.deadline.timestamp()), nonce=snapshot.nonce)
        calculated_digest = typed_data_digest(snapshot.domain, assertion)
        recovered = recover_evidence_assertion(snapshot.domain, assertion, signature)
        recovered_bytes = bytes.fromhex(recovered[2:])
        if recovered_bytes != key.ethereum_address: raise EvidenceProtocolError("signer address mismatch")
    except EvidenceProtocolError:
        raise
    except Exception as exc:
        raise EvidenceProtocolError("invalid attestation signature") from exc
    if db.query(EvidenceAttestation).filter_by(signing_key_id=key.id, nonce=snapshot.nonce).first():
        raise EvidenceProtocolError("attestation nonce replay")
    row = EvidenceAttestation(attestation_id=str(uuid.uuid4()), package_id=package_id, requirement_id=snapshot.requirement_id,
        manifest_digest=snapshot.manifest_digest, organization_id=requirement.organization_id, signing_key_id=key.id,
        purpose=requirement.purpose, eip712_domain_json=snapshot.domain.as_dict(), assertion_json=assertion_to_json(assertion),
        typed_data_digest=calculated_digest, nonce=snapshot.nonce, signed_at=snapshot.signed_at, deadline=snapshot.deadline,
        signature=bytes.fromhex(signature.removeprefix("0x")), recovered_address=recovered_bytes,
        verified_at=now, status="VALID")
    db.add(row); db.flush()
    all_requirements = db.query(EvidenceAttestationRequirement).filter_by(package_id=package_id).all()
    accepted = {(a.organization_id, a.purpose) for a in db.query(EvidenceAttestation).filter_by(package_id=package_id, status="VALID").all()}
    final_requirements = materialize_requirements(db, package_id)
    if all((r.organization_id, r.purpose) in accepted for r in final_requirements):
        package.status = "FINALIZED"; package.finalized_at = datetime.now(timezone.utc)
        create_anchor_intent_for_finalization(db, package, failpoint=p4b_failpoint)
    db.flush()
    return row
