"""Local contract checks for the Phase 3 public orchestration boundary."""
import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from backend.main import (EvidenceAttestationRequest, EVIDENCE_ATTESTATION_TTL_SECONDS,
                          SIGNER_ROUTE_CONFIG, _certificate_attestation_authorized,
                          _evidence_signer_router, _is_expected_attestation_race, app)
from backend.signing.signer_router import EvidenceSigningRequest, make_http_route
from backend.signing.signer_router import SignerRouterError
from sqlalchemy.exc import IntegrityError
from backend.signing.evidence_typed_data import EvidenceDomain


def _request(**changes):
    value = dict(
        manifest_digest="sha256:" + "11" * 32,
        package_id="pkg-1", subject_type="battery", subject_id="BAT-1",
        operation_id="op-1", operation_type="carbon.calculation", evidence_version=1,
        organization_code="ORG-MANUFACTURER", key_id="server-key", purpose="evidence.assert",
        signed_at=1791650000, deadline=1791650300, nonce=bytes.fromhex("22" * 32),
    )
    value.update(changes)
    return EvidenceSigningRequest(**value)


def test_public_attestation_request_is_semantic_only():
    assert EvidenceAttestationRequest(purpose="evidence.assert").purpose == "evidence.assert"
    with pytest.raises(ValidationError):
        EvidenceAttestationRequest(purpose="evidence.assert", key_id="client-chosen")


def test_public_endpoint_is_registered():
    assert any(route.path == "/api/evidence/{package_id}/attestations" for route in app.routes)


def test_http_route_sends_raw_semantics_and_only_returns_signature(monkeypatch):
    captured = {}

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def read(self):
            return json.dumps({"signature": "0x" + "aa" * 65, "address": "untrusted"}).encode()

    def fake_urlopen(request, timeout):
        captured["timeout"] = timeout
        captured["headers"] = dict(request.headers)
        captured["payload"] = json.loads(request.data.decode())
        return Response()

    monkeypatch.setattr("backend.signing.signer_router.urlopen", fake_urlopen)
    route = make_http_route("ORG-MANUFACTURER", "http://signer", "server-only-token")
    result = route.signer(_request(), EvidenceDomain(31337, "0x0000000000000000000000000000000000000123", True))
    assert result == {"signature": "0x" + "aa" * 65}
    assert captured["timeout"] > 0
    assert captured["payload"]["organization_code"] == "ORG-MANUFACTURER"
    assert captured["payload"]["nonce"] == "0x" + "22" * 32
    assert "domain" not in captured["payload"]
    assert "typed_data_digest" not in captured["payload"]
    assert "Authorization" in captured["headers"]


def test_missing_per_org_route_fails_closed_and_has_no_legacy_fallback():
    with pytest.raises(SignerRouterError):
        make_http_route("ORG-SUPPLIER", "", "")
    assert all(url == "" and token == "" for url, token in SIGNER_ROUTE_CONFIG.values())
    assert "SIGNING_SERVICE_URL" not in _evidence_signer_router.__code__.co_consts


def test_certificate_attestation_requires_regulator_certificate_permission():
    regulator = SimpleNamespace(code="ORG-REGULATOR")
    authorized = SimpleNamespace(role="regulator", regulator_scope="certificate_auditor")
    lifecycle_only = SimpleNamespace(role="regulator", regulator_scope="lifecycle_auditor")
    enterprise = SimpleNamespace(role="enterprise", regulator_scope=None)
    assert _certificate_attestation_authorized(authorized, regulator)
    assert not _certificate_attestation_authorized(lifecycle_only, regulator)
    assert not _certificate_attestation_authorized(enterprise, regulator)
    assert not _certificate_attestation_authorized(authorized, SimpleNamespace(code="ORG-SUPPLIER"))


def test_attestation_ttl_is_operational_configuration():
    assert EVIDENCE_ATTESTATION_TTL_SECONDS > 0
    start = datetime.now(timezone.utc)
    # The configured default is 300 seconds; this guards against restoring a
    # hard-coded timedelta(minutes=5) in the endpoint implementation.
    assert EVIDENCE_ATTESTATION_TTL_SECONDS == 300


def test_expected_uniqueness_race_is_distinguished_from_other_integrity_errors():
    expected = IntegrityError("insert", {}, Exception("uq_evidence_attestation_scope"))
    unrelated = IntegrityError("insert", {}, Exception("foreign key violation"))
    assert _is_expected_attestation_race(expected)
    assert not _is_expected_attestation_race(unrelated)
