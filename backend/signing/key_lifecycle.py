"""Organization signing-key registry operations.

Private key material is deliberately absent from every operation here.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

from models import Organization, OrganizationSigningKey, OrganizationSigningKeyPurpose, SigningKeyEvent
from .evidence_typed_data import validate_public_key

ALLOWED_PURPOSES = {"evidence.assert", "handover.offer", "handover.accept", "certificate.issue", "certificate.status"}
ROLE_PURPOSES = {
    "business": {"evidence.assert", "handover.offer", "handover.accept"},
    "certificate_issuer": {"certificate.issue", "certificate.status"},
}


class KeyLifecycleError(ValueError):
    pass


def _event(db, key, event_type, actor_user_id=None, reason=None, effective_at=None):
    db.add(SigningKeyEvent(event_id=str(uuid.uuid4()), signing_key_id=key.id,
                           organization_id=key.organization_id, event_type=event_type,
                           actor_user_id=actor_user_id, reason=reason,
                           effective_at=effective_at, metadata_json={}))


def register_key_metadata(db: Session, *, organization_id: str, key_id: str,
                          key_role: str, ethereum_address: bytes, public_key: bytes,
                          valid_from: datetime, purposes: set[str], fingerprint: str,
                          created_by_user_id: int | None = None) -> OrganizationSigningKey:
    organization = db.get(Organization, organization_id)
    if not organization or organization.status != "ACTIVE":
        raise KeyLifecycleError("organization is not active")
    if key_role not in ROLE_PURPOSES or not purposes or not purposes <= ROLE_PURPOSES[key_role]:
        raise KeyLifecycleError("purpose is not authorized for key role")
    if key_role == "certificate_issuer" and organization.code != "ORG-REGULATOR":
        raise KeyLifecycleError("certificate issuer keys are regulator-only")
    try:
        validate_public_key(public_key, ethereum_address)
    except Exception as exc:
        raise KeyLifecycleError(str(exc)) from exc
    key = OrganizationSigningKey(id=str(uuid.uuid4()), organization_id=organization_id,
        key_id=key_id, ethereum_address=ethereum_address, public_key=public_key,
        fingerprint=fingerprint, key_role=key_role, valid_from=valid_from,
        created_by_user_id=created_by_user_id, status="PENDING")
    db.add(key); db.flush()
    for purpose in purposes:
        db.add(OrganizationSigningKeyPurpose(signing_key_id=key.id, purpose=purpose))
    _event(db, key, "REGISTERED", created_by_user_id)
    db.flush()
    return key


def activate_key(db: Session, key_id: str, *, actor_user_id: int | None = None) -> OrganizationSigningKey:
    key = db.query(OrganizationSigningKey).filter_by(id=key_id).with_for_update().one()
    if key.status != "PENDING":
        raise KeyLifecycleError("only PENDING keys can be activated")
    active = db.query(OrganizationSigningKey).filter_by(organization_id=key.organization_id, key_role=key.key_role, status="ACTIVE").first()
    if active:
        raise KeyLifecycleError("an active key already exists for this organization and role")
    key.status = "ACTIVE"; key.activated_at = datetime.now(timezone.utc)
    _event(db, key, "ACTIVATED", actor_user_id, effective_at=key.activated_at)
    db.flush(); return key


def retire_key(db: Session, key_id: str, *, actor_user_id: int | None = None,
               effective_at: datetime | None = None) -> OrganizationSigningKey:
    key = db.query(OrganizationSigningKey).filter_by(id=key_id).with_for_update().one()
    if key.status != "ACTIVE": raise KeyLifecycleError("only ACTIVE keys can be retired")
    now = effective_at or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise KeyLifecycleError("retirement time must be timezone-aware")
    key.status = "RETIRED"; key.retired_at = now
    if key.valid_until is None or key.valid_until > now:
        key.valid_until = now
    _event(db, key, "RETIRED", actor_user_id, effective_at=key.retired_at)
    db.flush(); return key


def revoke_key(db: Session, key_id: str, *, effective_at: datetime, reason: str,
               actor_user_id: int | None = None) -> OrganizationSigningKey:
    key = db.query(OrganizationSigningKey).filter_by(id=key_id).with_for_update().one()
    if key.status not in {"ACTIVE", "RETIRED"} or not reason:
        raise KeyLifecycleError("key cannot be revoked")
    if effective_at.tzinfo is None:
        raise KeyLifecycleError("revocation effective time must be timezone-aware")
    now = datetime.now(timezone.utc)
    key.status = "REVOKED"; key.revoked_at = now
    key.revocation_effective_at = effective_at; key.revocation_reason = reason
    _event(db, key, "REVOKED", actor_user_id, reason=reason, effective_at=effective_at)
    db.flush(); return key


def rotate_key(db: Session, old_key_id: str, **new_key) -> OrganizationSigningKey:
    old = db.query(OrganizationSigningKey).filter_by(id=old_key_id).with_for_update().one()
    if old.status != "ACTIVE": raise KeyLifecycleError("only ACTIVE keys can rotate")
    effective_at = datetime.now(timezone.utc)
    retire_key(db, old.id, actor_user_id=new_key.get("created_by_user_id"), effective_at=effective_at)
    new_key.setdefault("valid_from", effective_at)
    if new_key["valid_from"] < effective_at:
        raise KeyLifecycleError("new key valid_from must be at or after rotation time")
    key = register_key_metadata(db, organization_id=old.organization_id, **new_key)
    activate_key(db, key.id, actor_user_id=new_key.get("created_by_user_id"))
    db.add(SigningKeyEvent(event_id=str(uuid.uuid4()), signing_key_id=key.id,
                           organization_id=key.organization_id, event_type="ROTATED",
                           effective_at=effective_at,
                           metadata_json={"old_key_id": old.key_id, "new_key_id": key.key_id}))
    return key


def key_valid_at(key: OrganizationSigningKey, signed_at: datetime) -> bool:
    def aware(value):
        if value is None or value.tzinfo is not None:
            return value
        return value.replace(tzinfo=timezone.utc)
    signed_at = aware(signed_at)
    valid_from = aware(key.valid_from)
    activated_at = aware(getattr(key, "activated_at", None))
    valid_until = aware(key.valid_until)
    revocation_effective_at = aware(key.revocation_effective_at)
    if (key.status == "PENDING" or signed_at.tzinfo is None or
            activated_at is None or valid_from is None or
            signed_at < valid_from or signed_at < activated_at):
        return False
    if valid_until is not None and signed_at >= valid_until:
        return False
    return revocation_effective_at is None or signed_at < revocation_effective_at
