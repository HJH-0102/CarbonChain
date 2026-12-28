"""Phase 3 attestation domain helpers, independent of HTTP and blockchain."""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from .attestation_policy import resolve_requirements
from signing.evidence_typed_data import EvidenceDomain, assertion_message, sign_evidence_assertion, recover_evidence_assertion, typed_data_digest


def create_signing_snapshot(*, manifest: dict[str, Any], organization_code: str,
                            manifest_digest: str, key_id: str, purpose: str, ttl_seconds: int = 300,
                            now: datetime | None = None) -> dict[str, Any]:
    current = now or datetime.now(timezone.utc)
    signed_at = int(current.timestamp())
    deadline = signed_at + ttl_seconds
    if ttl_seconds <= 0:
        raise ValueError("attestation TTL must be positive")
    nonce = secrets.token_bytes(32)
    message = assertion_message(
        manifest_digest=manifest_digest,
        package_id=manifest["package_id"], subject_type=manifest["subject"]["type"],
        subject_id=manifest["subject"]["id"], operation_id=manifest["operation"]["id"],
        operation_type=manifest["operation"]["type"], evidence_version=manifest["evidence"]["version"],
        organization_code=organization_code, key_id=key_id, purpose=purpose,
        signed_at=signed_at, deadline=deadline, nonce=nonce)
    return {"message": message, "signed_at": signed_at, "deadline": deadline, "nonce": nonce}


def verify_attestation(*, domain: EvidenceDomain, message: dict[str, Any], signature: str,
                       expected_address: str) -> str:
    recovered = recover_evidence_assertion(domain, message, signature)
    if recovered.lower() != expected_address.lower():
        raise ValueError("recovered address does not match registered key")
    return recovered


__all__ = ["resolve_requirements", "create_signing_snapshot", "verify_attestation", "typed_data_digest", "sign_evidence_assertion"]
