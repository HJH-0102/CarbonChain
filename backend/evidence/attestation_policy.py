"""Deterministic attestation requirement resolution."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class AttestationRequirementSpec:
    organization_id: str
    purpose: str
    key_role: str


def resolve_requirements(*, schema_id: str, origin_organization_id: str | None,
                         evidence_items: Iterable[dict],
                         resolve_organization=None,
                         organization_for_path: str | None = None,
                         issuer_organization_id: str | None = None,
                         regulator_organization_id: str = "ORG-REGULATOR") -> tuple[AttestationRequirementSpec, ...]:
    if not origin_organization_id:
        raise ValueError("production package origin organization is required")
    paths = {item["path"]: item["item"]["value"] for item in evidence_items}
    def org_id(value):
        if resolve_organization is None:
            return value
        return resolve_organization(value)
    if schema_id == "cc-carbon-evidence":
        return (AttestationRequirementSpec(origin_organization_id, "evidence.assert", "business"),)
    if schema_id == "cc-lifecycle-evidence":
        org = org_id(paths.get("/responsibility/organization-id")) if paths.get("/responsibility/organization-id") else None
        if org != origin_organization_id:
            raise ValueError("lifecycle origin must equal responsibility organization")
        stage = paths.get("/lifecycle/stage")
        if stage == "responsibility.transfer":
            source = org_id(paths.get("/responsibility/from-organization-id")) if paths.get("/responsibility/from-organization-id") else None
            target = org_id(paths.get("/responsibility/to-organization-id")) if paths.get("/responsibility/to-organization-id") else None
            if not source or not target or source == target or source != origin_organization_id:
                raise ValueError("invalid responsibility transfer parties")
            return (AttestationRequirementSpec(source, "handover.offer", "business"),
                    AttestationRequirementSpec(target, "handover.accept", "business"))
        return (AttestationRequirementSpec(org, "evidence.assert", "business"),)
    if schema_id == "cc-certificate-evidence":
        issuer = issuer_organization_id or (org_id(paths.get("/issuer/organization-id")) if paths.get("/issuer/organization-id") else None)
        if issuer != regulator_organization_id:
            raise ValueError("certificate issuer must be regulator")
        return (AttestationRequirementSpec(issuer, "certificate.issue", "certificate_issuer"),)
    raise ValueError("unsupported evidence schema for attestation policy")
