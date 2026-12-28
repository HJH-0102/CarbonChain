"""Trusted two-party handover Evidence flow."""
from __future__ import annotations

from sqlalchemy.orm import Session

from models import (ChainAnchorIntent, EvidenceAttestation, EvidencePackage,
                     EvidenceSeries, Organization, SignedBusinessOperation, User)
from signing.signer_router import SignerRouter

from .adapters import LifecycleEvidenceBuilder
from .orchestration import attest_package


def create_trusted_handover(
    db: Session,
    *,
    from_user: User,
    to_user: User,
    battery_id: str,
    operation_id: str,
    occurred_at: str,
    previous_state: str,
    next_state: str,
    reference: str,
    router: SignerRouter,
    transfer_operations: tuple[SignedBusinessOperation, SignedBusinessOperation],
) -> EvidencePackage:
    """Close Evidence for an already persisted canonical business transfer."""
    from_organization = _organization_code(db, from_user)
    to_organization = _organization_code(db, to_user)
    if not from_organization or not to_organization or from_organization == to_organization:
        raise ValueError("handover requires two distinct organizations")
    if len(transfer_operations) != 2:
        raise ValueError("handover requires the persisted outgoing and incoming business operations")
    outgoing, incoming = transfer_operations
    if outgoing.resource_id != battery_id or incoming.resource_id != battery_id:
        raise ValueError("DESIGN CONFLICT: transfer battery differs from Evidence subject")
    if outgoing.operation_id.rsplit(":", 1)[0] != incoming.operation_id.rsplit(":", 1)[0]:
        raise ValueError("DESIGN CONFLICT: transfer operation identities do not match")
    expected = {
        "battery_id": battery_id,
        "from_org": from_organization,
        "to_org": to_organization,
        "occurred_at": occurred_at,
        "previous_state": previous_state,
        "next_state": next_state,
        "reference": reference,
    }
    for operation in transfer_operations:
        payload = operation.payload_json or {}
        if (payload.get("passport_id"), payload.get("previous_state"), payload.get("next_state")) != (
            expected["battery_id"], expected["previous_state"], expected["next_state"]
        ):
            raise ValueError("DESIGN CONFLICT: transfer state differs from persisted business operation")
    if outgoing.payload_json.get("organization_id") != from_organization or incoming.payload_json.get("organization_id") != to_organization:
        raise ValueError("DESIGN CONFLICT: transfer organizations differ from persisted business operation")
    canonical_operation_id = outgoing.operation_id.rsplit(":", 1)[0]
    if operation_id != canonical_operation_id or reference != canonical_operation_id:
        raise ValueError("DESIGN CONFLICT: handover reference is not the canonical transfer identity")
    if outgoing.payload_json.get("issued_at") and datetime_from_iso(occurred_at) != datetime_from_epoch(outgoing.payload_json["issued_at"]):
        raise ValueError("DESIGN CONFLICT: transfer timestamp differs from persisted business operation")
    existing_series = db.query(EvidencePackage).join(
        EvidenceSeries, EvidenceSeries.series_id == EvidencePackage.series_id
    ).filter(EvidenceSeries.operation_id == operation_id).one_or_none()
    if existing_series:
        if existing_series.status not in {"FINALIZED", "PREPARED"}:
            raise ValueError("existing handover has an incompatible state")
        if existing_series.manifest_json and _semantic_identity(db, existing_series) != expected:
            raise ValueError("DESIGN CONFLICT: handover semantic identity differs")
        if existing_series.status == "PREPARED":
            attest_package(db, existing_series, router=router)
        _assert_closed(db, existing_series, from_organization, to_organization)
        return existing_series
    package = LifecycleEvidenceBuilder().build(
        db,
        user=from_user,
        battery_id=battery_id,
        stage="responsibility.transfer",
        previous_state=previous_state,
        next_state=next_state,
        occurred_at=occurred_at,
        operation_id=operation_id,
        from_organization_id=from_organization,
        to_organization_id=to_organization,
        reference=reference,
    )
    attest_package(db, package, router=router)
    _assert_closed(db, package, from_organization, to_organization)
    return package


def _organization_code(db: Session, user: User) -> str | None:
    """Use the protocol organization code even when users store a registry UUID."""
    if not user.organization_id:
        return None
    organization = db.get(Organization, user.organization_id)
    return organization.code if organization is not None else user.organization_id


def datetime_from_iso(value: str):
    from datetime import datetime
    return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)


def datetime_from_epoch(value: int):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(value, timezone.utc).replace(tzinfo=None)


def _semantic_identity(db: Session, package: EvidencePackage) -> dict:
    from .domain import _protocol_item
    paths = {item["path"]: item["item"].get("value") for item in (
        _protocol_item(row) for row in db.query(__import__("models").EvidenceItem).filter_by(package_id=package.package_id).all()
    )}
    return {
        "battery_id": package.manifest_json["subject"]["id"],
        "from_org": paths.get("/responsibility/from-organization-id"),
        "to_org": paths.get("/responsibility/to-organization-id"),
        "occurred_at": paths.get("/lifecycle/occurred-at"),
        "previous_state": paths.get("/lifecycle/previous-state"),
        "next_state": paths.get("/lifecycle/next-state"),
        "reference": paths.get("/reference/business"),
    }


def _assert_closed(db: Session, package: EvidencePackage, from_org: str, to_org: str) -> None:
    attestations = db.query(EvidenceAttestation).filter_by(package_id=package.package_id, status="VALID").all()
    purposes = {item.purpose for item in attestations}
    organizations = {
        organization.code if (organization := db.get(Organization, item.organization_id)) else item.organization_id
        for item in attestations
    }
    if (package.status != "FINALIZED" or len(attestations) != 2
            or purposes != {"handover.offer", "handover.accept"}
            or organizations != {from_org, to_org}
            or not db.query(ChainAnchorIntent).filter_by(package_id=package.package_id).one_or_none()):
        raise ValueError("handover closure is not a finalized two-party anchored package")
