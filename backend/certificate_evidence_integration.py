"""Wire the existing certificate issuance result into Evidence v2."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from sqlalchemy.orm import Session

from models import (CertificateRequest, CertificateVersion, EvidenceItem,
                    EvidencePackage, EvidenceSeries, SignedBusinessOperation, User)
from signing.signer_router import SignerRouter

from evidence.adapters import CertificateEvidenceProjectionService
from evidence.orchestration import attest_package
from evidence.normalization import normalize_decimal

CARBON_SCHEMA_DIGEST = "sha256:4c37700045a7e03fb6f14a5cb158b763f4e6d6cbf68dcff53f924c87a9f22aef"


def reconcile_confirmed_certificate_projection(db: Session, *, package_id: str) -> bool:
    """Project a confirmed certificate Evidence anchor into certificate state.

    The certificate request remains pending until its certificate Evidence
    package has a trusted V4 anchor. This function is deliberately narrow so
    confirmation of any other Evidence operation cannot mutate certificate
    business state.
    """
    package = db.get(EvidencePackage, package_id)
    if not package:
        return False
    series = db.get(EvidenceSeries, package.series_id)
    if not series or series.operation_type != "certificate.projection":
        return False
    prefix = "certificate.projection:"
    if not series.operation_id.startswith(prefix):
        raise ValueError("certificate projection operation identity is invalid")
    version_id = series.operation_id[len(prefix):]
    version = db.get(CertificateVersion, version_id)
    if not version:
        raise ValueError("confirmed certificate projection has no certificate version")
    request = db.get(CertificateRequest, version.request_id)
    if not request or request.battery_id != series.subject_id:
        raise ValueError("confirmed certificate projection has no matching request")
    if request.status not in {"pending_chain", "approved"}:
        raise ValueError("confirmed certificate projection has an invalid request state")
    if request.status == "pending_chain":
        request.status = "approved"
    if version.status == "issued":
        version.status = "active"
    operation = db.get(SignedBusinessOperation, version.chain_operation_id)
    if operation and operation.status == "signed":
        operation.status = "confirmed"
    return True


def integrate_issued_certificate(
    db: Session,
    *,
    request: CertificateRequest,
    issuer_user: User,
    router: SignerRouter,
) -> EvidencePackage:
    """Create/close the one Certificate Evidence package for an issued request."""
    if request.status not in {"pending_chain", "issued"}:
        raise ValueError("Certificate Evidence requires the canonical issued state")
    if not request.certificate_path or not request.certificate_hash:
        raise ValueError("issued certificate is missing its PDF and SHA256")
    pdf = Path(request.certificate_path)
    if not pdf.is_file():
        raise ValueError("issued certificate PDF is unavailable")
    actual_pdf_hash = hashlib.sha256(pdf.read_bytes()).hexdigest()
    if actual_pdf_hash != request.certificate_hash.removeprefix("sha256:"):
        raise ValueError("issued certificate PDF hash does not match the certificate record")
    version = (db.query(CertificateVersion)
               .filter_by(request_id=request.id, passport_id=request.battery_id, status="issued")
               .order_by(CertificateVersion.revision.desc()).first())
    if version is None:
        raise ValueError("canonical issued certificate version is missing")
    if version.pdf_sha256 != actual_pdf_hash:
        raise ValueError("certificate version PDF hash does not match the issued PDF")
    revision = version.revision
    operation_id = f"certificate.projection:{version.certificate_version_id}"
    existing = (db.query(EvidencePackage)
                .join(EvidenceSeries, EvidenceSeries.series_id == EvidencePackage.series_id)
                .filter(EvidenceSeries.operation_id == operation_id)
                .one_or_none())
    if existing:
        if existing.status == "PREPARED":
            attest_package(db, existing, router=router)
        return existing
    linked_package_id = (request.battery_data or {}).get("carbon_evidence_package_id")
    carbon_query = (db.query(EvidencePackage)
              .join(EvidenceSeries, EvidenceSeries.series_id == EvidencePackage.series_id)
              .filter(EvidenceSeries.subject_id == request.battery_id,
                      EvidenceSeries.operation_type == "carbon.calculation",
                      EvidencePackage.status == "FINALIZED"))
    carbon = (carbon_query.filter(EvidencePackage.package_id == linked_package_id).one_or_none()
              if linked_package_id else carbon_query.order_by(EvidencePackage.created_at.desc()).first())
    if not carbon:
        raise ValueError("issued certificate requires a FINALIZED Carbon Evidence package")
    carbon_schema = carbon.manifest_json.get("schema", {}) if carbon.manifest_json else {}
    if (carbon_schema.get("id"), carbon_schema.get("version"), carbon_schema.get("digest")) != (
        "cc-carbon-evidence", "2", CARBON_SCHEMA_DIGEST
    ):
        raise ValueError("certificate source is not the frozen Carbon Evidence v2 identity")
    source_rows = {row.path: row for row in db.query(EvidenceItem).filter_by(package_id=carbon.package_id).all()}
    required = ("/results/carbon-intensity", "/calculation/methodology_id",
                "/calculation/methodology_version", "/conformity/status")
    if any(path not in source_rows for path in required):
        raise ValueError("certificate source Carbon Evidence is incomplete")
    claims = request.battery_data or {}
    conformity = claims.get("rule_conformity")
    grade = claims.get("green_grade")
    if not isinstance(conformity, dict) or "is_conforming" not in conformity or not grade:
        raise ValueError("certificate audit facts are incomplete")
    source_conformity = source_rows["/conformity/status"].value_text
    expected_conformity = "CONFORMING" if conformity["is_conforming"] else "NON_CONFORMING"
    if source_conformity != expected_conformity:
        raise ValueError("certificate conformity claim differs from Carbon Evidence")
    source_carbon = source_rows["/results/carbon-intensity"].value_text
    claimed_carbon = claims.get("carbon_per_kWh")
    if claimed_carbon is None or normalize_decimal(str(claimed_carbon)) != normalize_decimal(str(source_carbon)):
        raise ValueError("certificate carbon claim differs from Carbon Evidence")
    methodology_version = claims.get("methodology_version")
    if methodology_version is None or str(methodology_version) != source_rows["/calculation/methodology_version"].value_text:
        raise ValueError("certificate methodology claim differs from Carbon Evidence")
    template_digest = "sha256:" + hashlib.sha256(json.dumps({
        "key": request.certificate_template_key or "carbonchain-standard-cn",
        "version": request.certificate_template_version or "CN-2026.1",
    }, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    projected = request.battery_data or {}
    package = CertificateEvidenceProjectionService().build(
        db,
        user=issuer_user,
        certificate=request,
        carbon_package=carbon,
        projected_claims={
            "carbon_intensity": source_carbon,
            "methodology_id": source_rows["/calculation/methodology_id"].value_text,
            "methodology_version": methodology_version,
            "conformity_status": expected_conformity,
            "grade": grade,
            "revision": revision,
        },
        pdf_sha256="sha256:" + actual_pdf_hash,
        template_digest=template_digest,
        operation_id=operation_id,
        strict_source_facts=True,
    )
    attest_package(db, package, router=router)
    return package
