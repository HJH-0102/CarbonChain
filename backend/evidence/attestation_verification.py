"""Independent EvidenceAttestation verification result semantics."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from signing.evidence_typed_data import (EvidenceDomain, EvidenceSigningError,
    assertion_from_json, assertion_from_manifest, assertion_to_json,
    recover_evidence_assertion, typed_data_digest, validate_public_key)
from signing.key_lifecycle import key_valid_at
from models import (EvidenceAttestation, EvidenceAttestationRequirement,
                    EvidencePackage, Organization, OrganizationSigningKey,
                    OrganizationSigningKeyPurpose)


class AttestationVerificationError(ValueError):
    pass


def verify_persisted_attestation(db, attestation_id: str,
                                 expected_domain: EvidenceDomain | None = None) -> str:
    """Verify persisted authority against a trusted, caller-supplied domain."""
    if expected_domain is None:
        raise AttestationVerificationError("INVALID_DOMAIN")
    attestation = db.get(EvidenceAttestation, attestation_id)
    if not attestation:
        raise AttestationVerificationError("NOT_FOUND")
    package = db.get(EvidencePackage, attestation.package_id)
    requirement = db.get(EvidenceAttestationRequirement, attestation.requirement_id)
    key = db.get(OrganizationSigningKey, attestation.signing_key_id)
    organization = db.get(Organization, attestation.organization_id)
    if not package or not requirement or not key or not organization:
        raise AttestationVerificationError("INVALID_REGISTRY")
    if (key.id != attestation.signing_key_id or
            requirement.package_id != package.package_id or
            requirement.organization_id != attestation.organization_id or
            key.organization_id != requirement.organization_id or
            key.key_role != requirement.key_role or
            attestation.purpose != requirement.purpose or
            not db.query(OrganizationSigningKeyPurpose).filter_by(
                signing_key_id=key.id, purpose=requirement.purpose).first()):
        raise AttestationVerificationError("INVALID_REGISTRY")
    assertion = assertion_from_json(attestation.assertion_json)
    try:
        if expected_domain.as_dict() != attestation.eip712_domain_json:
            raise AttestationVerificationError("INVALID_DOMAIN")
    except AttestationVerificationError:
        raise
    except Exception as exc:
        raise AttestationVerificationError("INVALID_DOMAIN") from exc
    return verify_evidence_attestation(
        package_manifest_digest=package.manifest_digest, assertion=assertion,
        stored_manifest_digest=attestation.manifest_digest, domain=expected_domain,
        stored_domain_json=attestation.eip712_domain_json,
        signature="0x" + attestation.signature.hex(), key=key,
        signed_at=attestation.signed_at, requirement=requirement,
        organization_id=attestation.organization_id, purpose=attestation.purpose,
        manifest=package.manifest_json, key_id=key.key_id,
        organization_code=organization.code,
        deadline=int(attestation.deadline.timestamp()), nonce=attestation.nonce,
        stored_typed_data_digest=attestation.typed_data_digest)


def verify_evidence_attestation(*, package_manifest_digest: bytes, assertion: dict[str, Any],
                                stored_manifest_digest: bytes, domain: EvidenceDomain,
                                stored_domain_json: dict[str, Any],
                                signature: str, key: Any,
                                signed_at: datetime, requirement: Any,
                                organization_id: str, purpose: str,
                                manifest: dict[str, Any], key_id: str,
                                organization_code: str,
                                deadline: int, nonce: bytes,
                                stored_typed_data_digest: bytes | None = None) -> str:
    if stored_manifest_digest != package_manifest_digest:
        raise AttestationVerificationError("INVALID_MANIFEST")
    if stored_domain_json != domain.as_dict():
        raise AttestationVerificationError("INVALID_DOMAIN")
    if requirement.organization_id != organization_id or requirement.purpose != purpose:
        raise AttestationVerificationError("INVALID_PURPOSE")
    try:
        validate_public_key(key.public_key, key.ethereum_address)
    except Exception as exc:
        raise AttestationVerificationError("INVALID_SIGNATURE") from exc
    if not key_valid_at(key, signed_at):
        if key.valid_until is not None and signed_at >= key.valid_until:
            raise AttestationVerificationError("INVALID_AFTER_VALID_UNTIL")
        if key.revocation_effective_at is not None and signed_at >= key.revocation_effective_at:
            raise AttestationVerificationError("INVALID_REVOKED_EFFECTIVE_AT_SIGNING")
        raise AttestationVerificationError("INVALID_BEFORE_VALID_FROM")
    try:
        actual = assertion_from_json(assertion) if isinstance(assertion.get("manifestDigest"), str) else assertion
        expected = assertion_from_manifest(manifest=manifest,
            manifest_digest="sha256:" + package_manifest_digest.hex(),
            organization_code=organization_code,
            key_id=key_id, purpose=purpose, signed_at=int(signed_at.timestamp()),
            deadline=deadline, nonce=nonce)
        if actual != expected:
            raise AttestationVerificationError("INVALID_MANIFEST")
        calculated_digest = typed_data_digest(domain, actual)
        if stored_typed_data_digest is not None and calculated_digest != stored_typed_data_digest:
            raise AttestationVerificationError("INVALID_SIGNATURE")
    except AttestationVerificationError:
        raise
    except Exception as exc:
        raise AttestationVerificationError("INVALID_SIGNATURE") from exc
    try:
        recovered = recover_evidence_assertion(domain, actual, signature)
    except EvidenceSigningError as exc:
        raise AttestationVerificationError("INVALID_SIGNATURE") from exc
    if recovered.lower() != "0x" + key.ethereum_address.hex():
        raise AttestationVerificationError("INVALID_SIGNATURE")
    return "VALID_CURRENT_KEY" if key.status == "ACTIVE" else (
        "VALID_HISTORICALLY_KEY_LATER_REVOKED" if key.status == "REVOKED" else "VALID_HISTORICALLY_KEY_RETIRED")
