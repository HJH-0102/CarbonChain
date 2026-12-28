"""Application orchestration around the frozen Evidence services.

This module contains no protocol primitives.  It only performs the existing
TX1 -> signer HTTP -> TX2 sequence for every materialized requirement.
"""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from config import EVIDENCE_ATTESTATION_TTL_SECONDS, EVIDENCE_SIGNING_CHAIN_ID, EVIDENCE_SIGNING_VERIFYING_CONTRACT
from models import EvidenceAttestation, EvidencePackage, Organization, OrganizationSigningKey, OrganizationSigningKeyPurpose, User
from signing.evidence_typed_data import production_domain
from signing.key_lifecycle import key_valid_at
from signing.signer_router import EvidenceSigningRequest, SignerRouter

from .attestation_service import EvidenceSigningSnapshot, accept_attestation, materialize_requirements


def attest_package(
    db: Session,
    package: EvidencePackage,
    *,
    router: SignerRouter,
    actor_user_id: int | None = None,
) -> list[EvidenceAttestation]:
    """Attest a prepared package through the configured internal signers.

    Idempotence is by the protocol's package/organization/purpose uniqueness
    constraint.  The signer is never given a private key or arbitrary typed
    data.
    """
    if package.status == "FINALIZED":
        return db.query(EvidenceAttestation).filter_by(package_id=package.package_id, status="VALID").all()
    if package.status != "PREPARED":
        raise ValueError(f"package must be PREPARED, got {package.status}")
    requirements = materialize_requirements(db, package.package_id)
    domain = production_domain(EVIDENCE_SIGNING_CHAIN_ID, EVIDENCE_SIGNING_VERIFYING_CONTRACT)
    now = datetime.now(timezone.utc)
    results = []
    manifest = package.manifest_json
    for requirement in requirements:
        existing = db.query(EvidenceAttestation).filter_by(
            package_id=package.package_id,
            organization_id=requirement.organization_id,
            purpose=requirement.purpose,
            status="VALID",
        ).one_or_none()
        if existing:
            results.append(existing)
            continue
        organization = db.get(Organization, requirement.organization_id)
        if not organization:
            raise ValueError("attestation organization is not registered")
        key = (db.query(OrganizationSigningKey)
               .filter_by(organization_id=organization.id, key_role=requirement.key_role, status="ACTIVE")
               .join(OrganizationSigningKeyPurpose, OrganizationSigningKeyPurpose.signing_key_id == OrganizationSigningKey.id)
               .filter(OrganizationSigningKeyPurpose.purpose == requirement.purpose)
               .one_or_none())
        if not key or not key_valid_at(key, now):
            raise ValueError(f"no active signing key for {organization.code}/{requirement.purpose}")
        nonce = secrets.token_bytes(32)
        deadline = now + timedelta(seconds=EVIDENCE_ATTESTATION_TTL_SECONDS)
        snapshot = EvidenceSigningSnapshot(
            requirement_id=requirement.id,
            organization_id=organization.id,
            signing_key_id=key.id,
            purpose=requirement.purpose,
            manifest_digest=package.manifest_digest,
            signed_at=now,
            deadline=deadline,
            nonce=nonce,
            domain=domain,
        )
        request = EvidenceSigningRequest(
            manifest_digest="sha256:" + package.manifest_digest.hex(),
            package_id=manifest["package_id"],
            subject_type=manifest["subject"]["type"],
            subject_id=manifest["subject"]["id"],
            operation_id=manifest["operation"]["id"],
            operation_type=manifest["operation"]["type"],
            evidence_version=manifest["evidence"]["version"],
            organization_code=organization.code,
            key_id=key.key_id,
            purpose=requirement.purpose,
            signed_at=int(now.timestamp()),
            deadline=int(deadline.timestamp()),
            nonce=nonce,
        )
        signature = router.sign_evidence_attestation(request, domain)["signature"]
        results.append(accept_attestation(db, package_id=package.package_id, snapshot=snapshot, signature=signature))
    db.commit()
    return results
