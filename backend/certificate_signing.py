"""Immutable certificate claims, detached signature, and database version record."""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

from sqlalchemy.orm import Session

from config import (BUSINESS_SIGNING_CHAIN_ID, BUSINESS_SIGNING_CONTRACT_ADDRESS,
                    REGULATOR_ORGANIZATION_ID)
from models import CertificateVersion, Organization, OrganizationSigningKey, SignedBusinessOperation
from organization_signing import request_signature
from signing_protocol import (
    PROTOCOL, SCHEMA_VERSION, certificate_typed_data, canonical_json,
    recover_typed_data, sha256_digest,
)


def _utc_seconds(value: datetime) -> int:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return int(value.astimezone(timezone.utc).timestamp())


def _fixed(value, places: int = 6) -> str:
    decimal = Decimal(str(value or 0)).quantize(Decimal(1).scaleb(-places))
    return format(decimal, "f")


def _snapshot_value(value):
    if isinstance(value, float):
        return _fixed(value)
    if isinstance(value, dict):
        return {str(key): _snapshot_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_snapshot_value(item) for item in value]
    return value


def build_claims(*, request, battery, serial: str, issue_at: datetime,
                 valid_until: datetime, template_key: str, template_version: str) -> dict:
    data = request.battery_data or {}
    return {
        "schema_version": SCHEMA_VERSION,
        "certificate_serial": serial,
        "passport_id": request.battery_id,
        "battery_type": request.battery_type or "",
        "issuer_organization_id": REGULATOR_ORGANIZATION_ID,
        "subject_enterprise_id": request.enterprise_id,
        "green_grade": str(data.get("green_grade", "B")),
        "total_carbon_kgco2e": _fixed(data.get("C_cradle_to_gate", data.get("C_total", 0))),
        "carbon_intensity_kgco2e_per_kwh": _fixed(data.get("carbon_per_kWh", 0)),
        "capacity_kwh": _fixed(data.get("capacity_kwh", getattr(battery, "capacity_kwh", 0))),
        "methodology_version": getattr(battery, "methodology_version", None) or "",
        "template_key": template_key,
        "template_version": template_version,
        "issued_at": datetime.fromtimestamp(_utc_seconds(issue_at), timezone.utc).isoformat().replace("+00:00", "Z"),
        "valid_until": datetime.fromtimestamp(_utc_seconds(valid_until), timezone.utc).isoformat().replace("+00:00", "Z"),
        "data_quality": getattr(battery, "data_quality", "demonstration"),
    }


def prepare_signed_certificate_version(*, db: Session, request, battery, pdf_path: str,
                                       issue_at: datetime, valid_until: datetime,
                                       template_key: str, template_version: str,
                                       operator_id: int, revision: int = 1,
                                       supersedes: str | None = None) -> tuple[CertificateVersion, SignedBusinessOperation, dict]:
    if not BUSINESS_SIGNING_CONTRACT_ADDRESS:
        raise RuntimeError("Certificate signing domain is not configured")
    organization = db.query(Organization).filter_by(code=REGULATOR_ORGANIZATION_ID).one_or_none()
    organization_ids = [REGULATOR_ORGANIZATION_ID]
    if organization is not None and organization.id != REGULATOR_ORGANIZATION_ID:
        organization_ids.insert(0, organization.id)
    key = db.query(OrganizationSigningKey).filter(
        OrganizationSigningKey.organization_id.in_(organization_ids),
        OrganizationSigningKey.purpose == "certificate_issuer",
        OrganizationSigningKey.status.in_(("ACTIVE", "active")),
    ).order_by(OrganizationSigningKey.valid_from.desc()).first()
    if not key:
        raise RuntimeError("No active regulator certificate issuer key is registered")
    pdf_sha256 = hashlib.sha256(Path(pdf_path).read_bytes()).hexdigest()
    serial = request.certificate_serial or request.battery_id
    claims = build_claims(request=request, battery=battery, serial=serial, issue_at=issue_at,
                          valid_until=valid_until, template_key=template_key,
                          template_version=template_version)
    claims_digest = sha256_digest(claims)
    version_id = f"{serial}:r{revision}"
    operation_id = f"certificate.issue:{version_id}"
    nonce = str(uuid.uuid4())
    signed_at = datetime.now(timezone.utc)
    issued_at = _utc_seconds(signed_at)
    payload = {
        "certificate_version_id": version_id, "passport_id": request.battery_id,
        "revision": revision, "supersedes": supersedes or "",
        "issuer_organization_id": REGULATOR_ORGANIZATION_ID, "signer_key_id": key.key_id,
        "claims_digest": claims_digest, "pdf_sha256": pdf_sha256,
        "methodology_digest": sha256_digest({"version": claims["methodology_version"]}),
        "factor_set_digest": sha256_digest({"factor_version": (request.battery_data or {}).get("factor_version", "")}),
        "calculation_snapshot_digest": sha256_digest(_snapshot_value(request.battery_data or {})),
        "template_version_digest": sha256_digest({"key": template_key, "version": template_version}),
        "issued_at": issued_at, "valid_from": _utc_seconds(issue_at), "valid_until": _utc_seconds(valid_until),
        "schema_version": SCHEMA_VERSION, "operation_id": operation_id, "nonce": nonce,
        "deadline": issued_at + 21600,
    }
    signed = request_signature(kind="certificate", organization_id=REGULATOR_ORGANIZATION_ID,
                               key_id=key.key_id, chain_id=BUSINESS_SIGNING_CHAIN_ID,
                               contract_address=BUSINESS_SIGNING_CONTRACT_ADDRESS, payload=payload)
    typed = certificate_typed_data(chain_id=BUSINESS_SIGNING_CHAIN_ID,
                                   contract_address=BUSINESS_SIGNING_CONTRACT_ADDRESS, payload=payload)
    recovered = recover_typed_data(typed, signed["signature"])
    if recovered.lower() != key.address.lower() or signed["address"].lower() != key.address.lower():
        raise RuntimeError("Certificate signature does not match the registered issuer key")
    operation = SignedBusinessOperation(
        operation_id=operation_id, operation_type="certificate.issue",
        organization_id=REGULATOR_ORGANIZATION_ID, operator_id=operator_id,
        resource_id=request.battery_id, signer_key_id=key.key_id,
        payload_json=payload, payload_digest=claims_digest, signature=signed["signature"],
        recovered_address=recovered, nonce=nonce, issued_at=signed_at,
        deadline=datetime.fromtimestamp(payload["deadline"], timezone.utc), expected_version=revision - 1,
        protocol=PROTOCOL, schema_version=SCHEMA_VERSION, status="signed",
    )
    version = CertificateVersion(
        certificate_version_id=version_id, request_id=request.id, passport_id=request.battery_id,
        revision=revision, supersedes_id=supersedes, claims_json=claims,
        claims_digest=claims_digest, pdf_path=pdf_path, pdf_sha256=pdf_sha256,
        signature=signed["signature"], issuer_organization_id=REGULATOR_ORGANIZATION_ID,
        issuer_key_id=key.key_id, protocol=PROTOCOL, schema_version=SCHEMA_VERSION,
        issued_at=issue_at, valid_from=issue_at, valid_until=valid_until,
        status="issued", chain_operation_id=operation_id,
    )
    return version, operation, {"payload": payload, "signature": signed["signature"]}


def detached_signature_payload(version: CertificateVersion, key: OrganizationSigningKey) -> dict:
    return {
        "protocol": version.protocol, "schema_version": version.schema_version,
        "certificate_version_id": version.certificate_version_id,
        "claims": version.claims_json, "claims_canonical_json": canonical_json(version.claims_json),
        "claims_digest_sha256": version.claims_digest, "pdf_sha256": version.pdf_sha256,
        "signature": version.signature, "issuer": {"organization_id": version.issuer_organization_id,
        "key_id": version.issuer_key_id, "address": key.address, "fingerprint": key.fingerprint},
    }
