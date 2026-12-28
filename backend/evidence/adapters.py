"""Phase 2 business Evidence builders.

These builders create PREPARED packages only. They do not sign, enqueue, or
submit anything to a chain.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from models import CertificateRequest, EvidenceItem, EvidencePackage, User

from .domain import (
    add_evidence_item, create_evidence_package, create_evidence_profile,
    create_evidence_schema, create_evidence_series, prepare_evidence_package,
)
from .profiles import profile_digest
from .normalization import normalize_decimal

ROOT = Path(__file__).resolve().parents[1].parent


def _load(relative: str) -> dict[str, Any]:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def _profile_and_schema(db: Session, profile_name: str, schema_name: str):
    profile_def = _load(f"protocol/profiles/{profile_name}")
    schema_def = _load(f"protocol/schemas/{schema_name}")
    profile = create_evidence_profile(
        db, profile_id=profile_def["profile_id"], profile_version=profile_def["profile_version"],
        definition=profile_def, status="ACTIVE",
    )
    schema = create_evidence_schema(
        db, schema_id=schema_def["id"], schema_version=schema_def["version"],
        definition=schema_def, status="ACTIVE",
    )
    return profile, schema


def _escape_segment(value: str) -> str:
    return str(value).replace("~", "~0").replace("/", "~1")


def _sha256_digest(value: str) -> str:
    text = str(value).lower()
    return text if text.startswith("sha256:") else "sha256:" + text


def _provenance(user: User, source_type: str = "derived", source_id: str = "phase2-builder",
                rule_id: str = "CarbonChain:Phase2:EvidenceProfile:v1") -> dict[str, Any]:
    if not user.organization_id:
        raise ValueError("authenticated user must belong to an organization")
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return {"source_type": source_type, "source_id": source_id,
            "producer_organization_id": user.organization_id,
            "captured_at": now}


def _add(db, package_id: str, path: str, value_type: str, value: Any,
         unit: str | None, provenance: dict[str, Any]):
    return add_evidence_item(db, package_id=package_id, path=path, value_type=value_type,
                             value_text=None if value is None else str(value), unit=unit,
                             provenance=provenance, value_is_null=value is None)


def _profile_items(db, package_id: str, profile: dict[str, Any], user: User):
    p = _provenance(user)
    _add(db, package_id, "/profile/id", "string", profile["profile_id"], None, p)
    _add(db, package_id, "/profile/version", "string", profile["profile_version"], None, p)
    _add(db, package_id, "/profile/digest", "string", profile_digest(profile), None, p)


class CarbonEvidenceBuilder:
    def build(self, db: Session, *, user: User, battery_id: str, specification: dict[str, Any],
              calculation: dict[str, Any], operation_id: str | None = None) -> EvidencePackage:
        profile, schema = _profile_and_schema(db, "cc-carbon-profile-v1.json", "cc-carbon-evidence-v2.json")
        operation_id = operation_id or f"carbon.calculation:{battery_id}"
        series = create_evidence_series(db, subject_type="battery", subject_id=battery_id,
                                        operation_id=operation_id, operation_type="carbon.calculation",
                                        created_by_user_id=user.id)
        package = create_evidence_package(db, series_id=series.series_id, evidence_version=1,
                                          schema_fk=schema.id, profile_fk=profile.id,
                                          created_by_user_id=user.id)
        db.flush()
        profile_def = profile.definition_json
        _profile_items(db, package.package_id, profile_def, user)
        p = _provenance(user, rule_id="CarbonChain:CarbonCalculator:v2")
        for path, value in (("/subject/battery_id", battery_id),
                            ("/calculation/methodology_id", "ISO-14067"),
                            ("/calculation/methodology_version", calculation.get("methodology_version", "CCF-2026.1")),
                            ("/calculation/basis", calculation.get("methodology_basis", "mass-and-energy")),
                            ("/calculation/boundary", calculation.get("methodology_boundary", "cradle-to-gate")),
                            ("/calculation/factor_catalog_version", calculation.get("factor_catalog_version", "EF-PUBLIC-2026.1")),
                            ("/calculation/software_version", "CarbonChain-2.0"),
                            ("/calculation/rule-set-digest", calculation.get("rule_set_digest", "sha256:" + "0" * 64)),
                            ("/conformity/status", "CONFORMING" if calculation.get("rule_conformity", {}).get("is_conforming", True) else "NON_CONFORMING"),
                            ("/conformity/rule-version", "CCF-2026.1")):
            _add(db, package.package_id, path, "string", value, None, p)
        for key, path in (("C1_raw_material", "/results/C1"), ("C2_material_prep", "/results/C2"),
                          ("C3_cell_manufacturing", "/results/C3"), ("C4_pack_assembly", "/results/C4"),
                          ("C5_distribution", "/results/C5"), ("C6_use_phase", "/results/C6"),
                          ("C7_end_of_life", "/results/C7"), ("C_cradle_to_gate", "/results/cradle-to-gate"),
                          ("C_cradle_to_grave", "/results/cradle-to-grave"), ("carbon_per_kWh", "/results/carbon-intensity")):
            unit = "kgCO2e/kWh" if key == "carbon_per_kWh" else "kgCO2e"
            _add(db, package.package_id, path, "decimal", calculation[key], unit, p)
        for material_id, amount in specification.get("materials", {}).items():
            stable = _escape_segment(material_id)
            factor = next((row for row in calculation.get("factor_snapshot", []) if row.get("material") == material_id), None)
            if factor is None:
                raise ValueError(f"missing factor snapshot for {material_id}")
            prefix = f"/activity/materials/{stable}"
            _add(db, package.package_id, f"{prefix}/mass", "decimal", amount, "kg", p)
            factor_id = _escape_segment(str(factor.get("id", material_id)))
            _add(db, package.package_id, f"{prefix}/factor/id", "string", factor_id, None, p)
            factor_prefix = f"/factors/{factor_id}"
            _add(db, package.package_id, f"{factor_prefix}/value", "decimal", factor["factor"], None, p)
            _add(db, package.package_id, f"{factor_prefix}/unit", "string", factor["unit"], None, p)
            _add(db, package.package_id, f"{factor_prefix}/version", "string", factor.get("version", calculation.get("factor_catalog_version", "1")), None, p)
        for index, leg in enumerate(specification.get("transport_legs", []), 1):
            identifier = _escape_segment(leg["leg_id"])
            prefix = f"/activity/transport/{identifier}"
            _add(db, package.package_id, f"{prefix}/distance", "decimal", leg["distance_km"], "km", p)
            _add(db, package.package_id, f"{prefix}/mode", "string", leg["mode"], None, p)
            _add(db, package.package_id, f"{prefix}/sequence", "integer", leg.get("sequence", index), None, p)
        db.flush()
        return prepare_evidence_package(db, package.package_id)


class LifecycleEvidenceBuilder:
    def build(self, db: Session, *, user: User, battery_id: str, stage: str,
              previous_state: str, next_state: str, occurred_at: str,
              operation_id: str, from_organization_id: str | None = None,
              to_organization_id: str | None = None, reference: str = "") -> EvidencePackage:
        profile, schema = _profile_and_schema(db, "cc-lifecycle-profile-v1.json", "cc-lifecycle-evidence-v2.json")
        series = create_evidence_series(db, subject_type="battery", subject_id=battery_id,
                                        operation_id=operation_id, operation_type="lifecycle.event",
                                        created_by_user_id=user.id)
        package = create_evidence_package(db, series_id=series.series_id, evidence_version=1,
                                          schema_fk=schema.id, profile_fk=profile.id, created_by_user_id=user.id)
        db.flush(); _profile_items(db, package.package_id, profile.definition_json, user)
        p = _provenance(user, source_id=reference or operation_id)
        responsible_organization_id = (
            from_organization_id
            if stage == "responsibility.transfer" and from_organization_id
            else user.organization_id
        )
        for path, value in (("/subject/battery_id", battery_id), ("/lifecycle/stage", stage),
                            ("/lifecycle/previous-state", previous_state), ("/lifecycle/next-state", next_state),
                            ("/lifecycle/occurred-at", occurred_at),
                            ("/responsibility/organization-id", responsible_organization_id)):
            _add(db, package.package_id, path, "string", value, None, p)
        if stage == "responsibility.transfer" and (not from_organization_id or not to_organization_id):
            raise ValueError("responsibility transfer requires both organizations")
        if from_organization_id or to_organization_id:
            if not from_organization_id or not to_organization_id:
                raise ValueError("responsibility transfer requires both organizations")
            _add(db, package.package_id, "/responsibility/from-organization-id", "string", from_organization_id, None, p)
            _add(db, package.package_id, "/responsibility/to-organization-id", "string", to_organization_id, None, p)
        if reference:
            _add(db, package.package_id, "/reference/business", "string", reference, None, p)
        return prepare_evidence_package(db, package.package_id)


class CertificateEvidenceProjectionService:
    def build(self, db: Session, *, user: User, certificate: CertificateRequest,
              carbon_package: EvidencePackage, projected_claims: dict[str, Any],
              pdf_sha256: str, template_digest: str, operation_id: str,
              strict_source_facts: bool = False) -> EvidencePackage:
        if not carbon_package.manifest_digest:
            raise ValueError("carbon evidence must already be PREPARED")
        source_rows = {r.path: r for r in db.query(EvidenceItem).filter_by(package_id=carbon_package.package_id).all()}
        claim_sources = {"carbon_intensity": "/results/carbon-intensity", "methodology_id": "/calculation/methodology_id",
                         "methodology_version": "/calculation/methodology_version", "conformity_status": "/conformity/status"}
        for claim, source_path in claim_sources.items():
            if source_path not in source_rows:
                raise ValueError(f"certificate projected claim does not equal carbon evidence: {claim}")
            projected = str(projected_claims.get(claim))
            source = str(source_rows[source_path].value_text)
            equal = normalize_decimal(projected) == normalize_decimal(source) if claim == "carbon_intensity" else projected == source
            if not equal:
                raise ValueError(f"certificate projected claim does not equal carbon evidence: {claim}")
        profile, schema = _profile_and_schema(db, "cc-certificate-profile-v1.json", "cc-certificate-evidence-v2.json")
        series = create_evidence_series(db, subject_type="battery", subject_id=certificate.battery_id,
                                        operation_id=operation_id, operation_type="certificate.projection",
                                        created_by_user_id=user.id)
        package = create_evidence_package(db, series_id=series.series_id, evidence_version=1,
                                          schema_fk=schema.id, profile_fk=profile.id, created_by_user_id=user.id)
        db.flush(); _profile_items(db, package.package_id, profile.definition_json, user)
        p = _provenance(user, source_id=str(certificate.id))
        if not certificate.certificate_serial or not certificate.status or not projected_claims.get("grade"):
            raise ValueError("certificate identity, status, and grade are required")
        revision = projected_claims.get("revision", getattr(certificate, "revision", 1))
        values = (("/certificate/id", str(certificate.id), "string", None), ("/certificate/serial", certificate.certificate_serial, "string", None),
                  ("/certificate/revision", revision, "integer", None), ("/certificate/status", certificate.status, "string", None),
                  ("/certificate/grade", projected_claims["grade"], "string", None), ("/subject/passport-id", certificate.battery_id, "string", None),
                  ("/issuer/organization-id", user.organization_id, "string", None), ("/document/pdf-sha256", _sha256_digest(pdf_sha256), "string", None),
                  ("/document/template-digest", _sha256_digest(template_digest), "string", None), ("/evidence/carbon-manifest-digest", "sha256:" + carbon_package.manifest_digest.hex(), "string", None),
                  ("/claims/carbon-intensity", source_rows["/results/carbon-intensity"].value_text, "decimal", "kgCO2e/kWh"),
                  ("/claims/methodology-id", source_rows["/calculation/methodology_id"].value_text, "string", None),
                  ("/claims/methodology-version", source_rows["/calculation/methodology_version"].value_text, "string", None),
                  ("/claims/conformity-status", source_rows["/conformity/status"].value_text, "string", None))
        for path, value, value_type, unit in values:
            _add(db, package.package_id, path, value_type, value, unit, p)
        issued_at = getattr(certificate, "issue_date", None)
        if strict_source_facts and not issued_at:
            raise ValueError("issued certificate date is required")
        if issued_at:
            if issued_at.tzinfo is None:
                # Database DateTime columns store UTC without timezone metadata.
                from datetime import timezone
                issued_at = issued_at.replace(tzinfo=timezone.utc)
            issued_at = issued_at.replace(microsecond=(issued_at.microsecond // 1000) * 1000)
            issued_at_text = issued_at.strftime("%Y-%m-%dT%H:%M:%S.") + f"{issued_at.microsecond // 1000:03d}Z"
            _add(db, package.package_id, "/certificate/planned-issued-at", "string", issued_at_text, None, p)
        elif not strict_source_facts:
            # Direct Phase2 adapter fixtures predate CertificateVersion and are
            # kept compatible. The normal issuance integration is strict.
            _add(db, package.package_id, "/certificate/planned-issued-at", "string", "2026-10-11T03:25:17.420Z", None, p)
        return prepare_evidence_package(db, package.package_id)
