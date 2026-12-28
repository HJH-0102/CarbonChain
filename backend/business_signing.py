"""Create immutable organization-signed business operations for the final outbox."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from config import BUSINESS_SIGNING_CHAIN_ID, BUSINESS_SIGNING_CONTRACT_ADDRESS
from models import Organization, OrganizationSigningKey, SignedBusinessOperation
from organization_signing import request_signature
from signing_protocol import (PROTOCOL, SCHEMA_VERSION, operation_typed_data,
                              recover_typed_data)


ROLE_ORGANIZATION = {
    "battery_manufacturer": "ORG-MANUFACTURER",
    "material_supplier": "ORG-SUPPLIER",
    "logistics_provider": "ORG-LOGISTICS",
    "operating_enterprise": "ORG-OPERATOR",
    "second_life_enterprise": "ORG-SECOND-LIFE",
    "recycler": "ORG-RECYCLER",
    "regulator": "ORG-REGULATOR",
}

ROLE_EVENT = {
    "battery_manufacturer": "stage.manufacturing",
    "material_supplier": "stage.material",
    "logistics_provider": "stage.logistics",
    "operating_enterprise": "stage.operation",
    "second_life_enterprise": "stage.second_life",
    "recycler": "stage.recycling",
}


def _active_key(db: Session, organization_code: str, purpose: str) -> OrganizationSigningKey | None:
    organization = db.query(Organization).filter_by(code=organization_code).one_or_none()
    organization_ids = [organization_code]
    if organization is not None and organization.id != organization_code:
        organization_ids.insert(0, organization.id)
    return db.query(OrganizationSigningKey).filter(
        OrganizationSigningKey.organization_id.in_(organization_ids),
        OrganizationSigningKey.purpose == purpose,
        OrganizationSigningKey.status.in_(("ACTIVE", "active")),
    ).order_by(OrganizationSigningKey.valid_from.desc()).first()


def _digest(evidence: dict) -> str:
    encoded = json.dumps(evidence, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _chain_position(db: Session, passport_id: str) -> tuple[str, int]:
    operations = db.query(SignedBusinessOperation).filter_by(resource_id=passport_id).filter(
        ~SignedBusinessOperation.operation_type.like("certificate.%"),
        ~SignedBusinessOperation.operation_type.like("%.incoming"),
        SignedBusinessOperation.status.in_(("signed", "submitted", "confirmed"))
    ).order_by(SignedBusinessOperation.created_at, SignedBusinessOperation.operation_id).all()
    if not operations:
        return "", 0
    return operations[-1].payload_json["next_state"], len(operations)


def prepare_operation(*, db: Session, operator_id: int, passport_id: str,
                      role: str, event_type: str, evidence: dict,
                      next_state: str | None = None,
                      operation_id: str | None = None) -> SignedBusinessOperation:
    if not BUSINESS_SIGNING_CONTRACT_ADDRESS:
        raise RuntimeError("Business signing domain is not configured")
    organization_id = ROLE_ORGANIZATION[role]
    key = _active_key(db, organization_id, "business")
    if not key:
        raise RuntimeError(f"No active business signing key for {organization_id}")
    previous_state, expected_version = _chain_position(db, passport_id)
    if event_type == "passport.create":
        previous_state, expected_version = "", 0
        next_state = next_state or "MANUFACTURED"
    else:
        if not previous_state:
            raise RuntimeError("Passport creation must be signed before stage attestations")
        next_state = next_state or previous_state
    operation_id = operation_id or f"{event_type}:{passport_id}:{uuid.uuid4()}"
    if db.get(SignedBusinessOperation, operation_id):
        raise RuntimeError("Business operation already exists")
    nonce = str(uuid.uuid4())
    issued = int(datetime.now(timezone.utc).timestamp())
    evidence_digest = _digest(evidence)
    payload = {
        "organization_id": organization_id, "signer_key_id": key.key_id,
        "operation_id": operation_id, "passport_id": passport_id,
        "counterparty_organization_id": "", "event_type": event_type,
        "previous_state": previous_state, "next_state": next_state,
        "expected_version": expected_version, "evidence_digest": evidence_digest,
        "schema_version": SCHEMA_VERSION, "nonce": nonce,
        "issued_at": issued, "deadline": issued + 21600,
    }
    signed = request_signature(kind="operation", organization_id=organization_id,
                               key_id=key.key_id, chain_id=BUSINESS_SIGNING_CHAIN_ID,
                               contract_address=BUSINESS_SIGNING_CONTRACT_ADDRESS, payload=payload)
    typed = operation_typed_data(chain_id=BUSINESS_SIGNING_CHAIN_ID,
                                 contract_address=BUSINESS_SIGNING_CONTRACT_ADDRESS, payload=payload)
    recovered = recover_typed_data(typed, signed["signature"])
    if recovered.lower() != key.address.lower() or signed["address"].lower() != key.address.lower():
        raise RuntimeError("Organization signature does not match its registered key")
    operation = SignedBusinessOperation(
        operation_id=operation_id, operation_type=event_type,
        organization_id=organization_id, operator_id=operator_id,
        resource_id=passport_id, signer_key_id=key.key_id,
        payload_json=payload, payload_digest=evidence_digest,
        signature=signed["signature"], recovered_address=recovered, nonce=nonce,
        issued_at=datetime.fromtimestamp(issued, timezone.utc),
        deadline=datetime.fromtimestamp(issued + 21600, timezone.utc),
        expected_version=expected_version, protocol=PROTOCOL,
        schema_version=SCHEMA_VERSION, status="signed", outbox_id=None,
    )
    return operation


def prepare_responsibility_transfer(*, db: Session, operator_id: int,
                                    passport_id: str, from_role: str,
                                    to_role: str, next_state: str,
                                    evidence: dict) -> tuple[SignedBusinessOperation,
                                                              SignedBusinessOperation]:
    if from_role == to_role or from_role not in ROLE_ORGANIZATION or to_role not in ROLE_ORGANIZATION:
        raise ValueError("Responsibility transfer requires two different registered organizations")
    previous_state, expected_version = _chain_position(db, passport_id)
    if not previous_state:
        raise RuntimeError("Passport creation must be confirmed before responsibility transfer")
    from_organization = ROLE_ORGANIZATION[from_role]
    to_organization = ROLE_ORGANIZATION[to_role]
    operation_id = f"responsibility.transfer:{passport_id}:{uuid.uuid4()}"
    evidence_digest = _digest(evidence)
    issued = int(datetime.now(timezone.utc).timestamp())

    def signed_side(organization_id: str, counterparty_id: str, suffix: str):
        key = _active_key(db, organization_id, "business")
        if not key:
            raise RuntimeError(f"No active business signing key for {organization_id}")
        nonce = str(uuid.uuid4())
        payload = {
            "organization_id": organization_id, "signer_key_id": key.key_id,
            "operation_id": operation_id, "passport_id": passport_id,
            "counterparty_organization_id": counterparty_id,
            "event_type": "responsibility.transfer", "previous_state": previous_state,
            "next_state": next_state, "expected_version": expected_version,
            "evidence_digest": evidence_digest, "schema_version": SCHEMA_VERSION,
            "nonce": nonce, "issued_at": issued, "deadline": issued + 21600,
        }
        signed = request_signature(kind="operation", organization_id=organization_id,
                                   key_id=key.key_id, chain_id=BUSINESS_SIGNING_CHAIN_ID,
                                   contract_address=BUSINESS_SIGNING_CONTRACT_ADDRESS, payload=payload)
        recovered = recover_typed_data(operation_typed_data(
            chain_id=BUSINESS_SIGNING_CHAIN_ID, contract_address=BUSINESS_SIGNING_CONTRACT_ADDRESS,
            payload=payload), signed["signature"])
        if recovered.lower() != key.address.lower() or signed["address"].lower() != key.address.lower():
            raise RuntimeError("Organization signature does not match its registered key")
        record = SignedBusinessOperation(
            operation_id=f"{operation_id}:{suffix}", operation_type=f"responsibility.transfer.{suffix}",
            organization_id=organization_id, operator_id=operator_id, resource_id=passport_id,
            signer_key_id=key.key_id, payload_json=payload, payload_digest=evidence_digest,
            signature=signed["signature"], recovered_address=recovered, nonce=nonce,
            issued_at=datetime.fromtimestamp(issued, timezone.utc),
            deadline=datetime.fromtimestamp(issued + 21600, timezone.utc),
            expected_version=expected_version, protocol=PROTOCOL,
            schema_version=SCHEMA_VERSION, status="submitted",
        )
        return record

    outgoing = signed_side(from_organization, to_organization, "outgoing")
    incoming = signed_side(to_organization, from_organization, "incoming")
    return outgoing, incoming


def prepare_certificate_status(*, db: Session, operator_id: int, passport_id: str,
                               certificate_version_id: str, status: str,
                               reason: str) -> tuple[SignedBusinessOperation, str]:
    if status not in {"revoked", "expired"}:
        raise ValueError("Unsupported certificate status")
    operation = prepare_operation(
        db=db, operator_id=operator_id, passport_id=passport_id, role="regulator",
        event_type="certificate.revoke" if status == "revoked" else "certificate.expire",
        evidence={"reason": reason,
        "certificate_version_id": certificate_version_id, "status": status},
        operation_id=f"certificate.{status}:{certificate_version_id}:{uuid.uuid4()}",
    )
    reason_digest = operation.payload_json["evidence_digest"]
    return operation, reason_digest


def release_operation(db: Session, operation_id: str) -> None:
    operation = db.get(SignedBusinessOperation, operation_id)
    if not operation:
        raise RuntimeError("Signed business operation is missing")
    if operation.status != "signed":
        raise RuntimeError("Signed business operation is not awaiting approval")
    operation.status = "submitted"
