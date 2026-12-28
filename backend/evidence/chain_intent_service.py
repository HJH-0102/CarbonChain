"""P4-B atomic closure snapshot and desired-chain-state persistence."""
from __future__ import annotations

import uuid
from dataclasses import dataclass

from eth_utils import keccak, to_canonical_address
from sqlalchemy.orm import Session

from config import (CHAIN_V4_INTENT_CREATION_ENABLED, CHAIN_V4_TARGET_CHAIN_ID,
                    CHAIN_V4_TARGET_CONTRACT_ADDRESS)
from models import (ChainAnchorIntent, ChainAnchorIntentAttestation, ChainOutbox,
                    ChainReconciliationFinding, EvidenceAttestation,
                    EvidenceAttestationRequirement, EvidencePackage)
from phase4.attestation_set import attestation_leaf, attestation_set_digest, package_id_hash


class ChainIntentError(RuntimeError):
    pass


@dataclass(frozen=True)
class ClosureMember:
    requirement: EvidenceAttestationRequirement
    attestation: EvidenceAttestation
    signature_hash: bytes
    leaf: bytes


def _domain(attestation: EvidenceAttestation) -> tuple[int, bytes]:
    value = attestation.eip712_domain_json
    if not isinstance(value, dict):
        raise ChainIntentError("persisted attestation domain is invalid")
    chain_id = value.get("chainId")
    contract = value.get("verifyingContract")
    if not isinstance(chain_id, int) or chain_id <= 0 or not isinstance(contract, str):
        raise ChainIntentError("persisted attestation domain is invalid")
    try:
        address = to_canonical_address(contract)
    except (TypeError, ValueError) as exc:
        raise ChainIntentError("persisted attestation domain is invalid") from exc
    return chain_id, address


def _closure(db: Session, package: EvidencePackage) -> list[ClosureMember]:
    requirements = (db.query(EvidenceAttestationRequirement)
                    .filter_by(package_id=package.package_id)
                    .order_by(EvidenceAttestationRequirement.id).all())
    if not requirements:
        raise ChainIntentError("finalized package requires at least one attestation requirement")
    members = []
    for requirement in requirements:
        attestation = db.query(EvidenceAttestation).filter_by(
            package_id=package.package_id, requirement_id=requirement.id, status="VALID"
        ).one_or_none()
        if attestation is None:
            raise ChainIntentError("closure requirement is not satisfied")
        signature_hash = keccak(attestation.signature)
        leaf = attestation_leaf(attestation.typed_data_digest, attestation.signature)
        members.append(ClosureMember(requirement, attestation, signature_hash, leaf))
    if len({member.attestation.attestation_id for member in members}) != len(members):
        raise ChainIntentError("closure contains duplicate attestation")
    if len({member.leaf for member in members}) != len(members):
        raise ChainIntentError("closure contains duplicate attestation leaf")
    return members


def create_anchor_intent_for_finalization(
    db: Session, package: EvidencePackage, *, failpoint: str | None = None,
) -> ChainAnchorIntent | None:
    """Create closure, immutable intent, and optional outbox inside the caller's TX2."""
    if not CHAIN_V4_INTENT_CREATION_ENABLED:
        return None
    if db.query(ChainAnchorIntent).filter_by(package_id=package.package_id).one_or_none():
        return None
    if not CHAIN_V4_TARGET_CHAIN_ID or not CHAIN_V4_TARGET_CONTRACT_ADDRESS:
        raise ChainIntentError("enabled V4 intent creation requires a configured target domain")
    try:
        target_address = to_canonical_address(CHAIN_V4_TARGET_CONTRACT_ADDRESS)
    except (TypeError, ValueError) as exc:
        raise ChainIntentError("configured V4 target contract is invalid") from exc

    members = _closure(db, package)
    domains = {_domain(member.attestation) for member in members}
    if len(domains) != 1:
        eligibility = "DOMAIN_INCONSISTENT"
        reason = "CHAIN_DOMAIN_INCONSISTENT"
        domain_chain_id = None
        domain_contract = None
    else:
        domain_chain_id, domain_contract = next(iter(domains))
        if (domain_chain_id, domain_contract) == (CHAIN_V4_TARGET_CHAIN_ID, target_address):
            eligibility = "READY"
            reason = None
        else:
            eligibility = "TARGET_MISMATCH"
            reason = "CHAIN_DOMAIN_MISMATCH"

    attestations = [(member.attestation.typed_data_digest, member.attestation.signature)
                    for member in members]
    set_digest = attestation_set_digest(
        package_id_hash(package.package_id), package.manifest_digest,
        package.evidence_version, attestations,
    )
    intent = ChainAnchorIntent(
        id=str(uuid.uuid4()), package_id=package.package_id,
        package_id_hash=package_id_hash(package.package_id),
        manifest_digest=package.manifest_digest, attestation_set_digest=set_digest,
        attestation_count=len(members), evidence_version=package.evidence_version,
        domain_chain_id=domain_chain_id, domain_verifying_contract=domain_contract,
        eligibility_status=eligibility, block_reason_code=reason,
    )
    db.add(intent)
    for member in members:
        db.add(ChainAnchorIntentAttestation(
            id=str(uuid.uuid4()), intent_id=intent.id,
            requirement_id=member.requirement.id,
            attestation_id=member.attestation.attestation_id,
            assertion_digest=member.attestation.typed_data_digest,
            signature_hash=member.signature_hash, attestation_leaf=member.leaf,
        ))
    db.flush()
    if failpoint == "after_closure":
        raise ChainIntentError("P4-B rollback test failpoint")
    if eligibility == "READY":
        db.add(ChainOutbox(
            id=str(uuid.uuid4()), intent_id=intent.id,
            operation_type="ANCHOR_EVIDENCE_V4", status="PENDING", attempt_count=0,
        ))
    else:
        db.add(ChainReconciliationFinding(
            id=str(uuid.uuid4()), intent_id=intent.id, finding_code=reason,
            status="OPEN", detail="closure attestation domain is not eligible for the configured V4 target",
        ))
    db.flush()
    return intent
