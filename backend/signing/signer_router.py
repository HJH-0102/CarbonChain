"""Evidence-specific organization signer routing.

The router accepts structured assertion inputs only. It never accepts an
arbitrary typed-data blob or a client-supplied signer URL.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable
import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .evidence_typed_data import EvidenceDomain, assertion_message, sign_evidence_assertion, recover_evidence_assertion


class SignerRouterError(PermissionError):
    pass


@dataclass(frozen=True)
class EvidenceSigningRequest:
    manifest_digest: str
    package_id: str
    subject_type: str
    subject_id: str
    operation_id: str
    operation_type: str
    evidence_version: int
    organization_code: str
    key_id: str
    purpose: str
    signed_at: int
    deadline: int
    nonce: bytes


@dataclass(frozen=True)
class SignerRoute:
    organization_code: str
    signer: Callable[[EvidenceSigningRequest, EvidenceDomain], dict[str, Any]]


class SignerRouter:
    def __init__(self, routes: dict[str, SignerRoute]):
        self._routes = dict(routes)

    def sign_evidence_attestation(self, request: EvidenceSigningRequest,
                                  domain: EvidenceDomain) -> dict[str, Any]:
        route = self._routes.get(request.organization_code)
        if route is None or route.organization_code != request.organization_code:
            raise SignerRouterError("no signer route for organization")
        return route.signer(request, domain)


def make_http_route(organization_code: str, base_url: str, service_token: str,
                    *, timeout: float = 10.0) -> SignerRoute:
    """Create a production route whose destination and credential are server-side only."""
    if not base_url or not service_token:
        raise SignerRouterError(f"signer route is not configured for {organization_code}")

    def sign(request: EvidenceSigningRequest, domain: EvidenceDomain) -> dict[str, Any]:
        # The signer runtime owns domain construction. The API sends only the raw semantic
        # request and the route credential; domain is deliberately not serialized here.
        payload = {**request.__dict__, "nonce": "0x" + request.nonce.hex()}
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        http_request = Request(
            f"{base_url.rstrip('/')}/v1/sign/evidence-attestation", data=body,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {service_token}"},
            method="POST")
        try:
            with urlopen(http_request, timeout=timeout) as response:
                if response.status < 200 or response.status >= 300:
                    raise SignerRouterError("signer request failed")
                decoded = json.loads(response.read().decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
            raise SignerRouterError("signer request failed") from exc
        signature = decoded.get("signature") if isinstance(decoded, dict) else None
        if not isinstance(signature, str) or not signature.startswith("0x"):
            raise SignerRouterError("signer response is malformed")
        return {"signature": signature}

    return SignerRoute(organization_code, sign)


def make_local_route_test_only(organization_code: str, private_keys: dict[str, bytes], addresses: dict[str, str]) -> SignerRoute:
    """TEST-ONLY local route; production uses the HTTP signer runtime."""
    def sign(request: EvidenceSigningRequest, domain: EvidenceDomain) -> dict[str, Any]:
        if request.key_id not in private_keys:
            raise SignerRouterError("key is not available in this signer runtime")
        message = assertion_message(**request.__dict__)
        signature = sign_evidence_assertion(private_keys[request.key_id], domain, message)
        recovered = recover_evidence_assertion(domain, message, signature)
        if addresses.get(request.key_id, "").lower() != recovered.lower():
            raise SignerRouterError("signer self-check failed")
        return {"signature": signature, "address": recovered}
    return SignerRoute(organization_code, sign)
