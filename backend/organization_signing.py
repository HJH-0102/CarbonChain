"""Business API client for the loopback-only restricted signing service."""
import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from config import (IS_PRODUCTION, SIGNER_ROUTE_CONFIG, SIGNING_SERVICE_TOKEN,
                    SIGNING_SERVICE_URL)


class SigningServiceUnavailable(RuntimeError):
    pass


def request_signature(*, kind: str, organization_id: str, key_id: str,
                      chain_id: int, contract_address: str, payload: dict) -> dict:
    route_url, route_token = SIGNER_ROUTE_CONFIG.get(organization_id, ("", ""))
    if route_url and route_token:
        service_url, service_token = route_url, route_token
    elif not IS_PRODUCTION and SIGNING_SERVICE_URL and SIGNING_SERVICE_TOKEN:
        service_url, service_token = SIGNING_SERVICE_URL, SIGNING_SERVICE_TOKEN
    else:
        raise SigningServiceUnavailable("Signing service credential is not configured")
    body = json.dumps({
        "kind": kind, "organization_id": organization_id, "key_id": key_id,
        "chain_id": chain_id, "contract_address": contract_address, "payload": payload,
    }, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    request = Request(
        f"{service_url.rstrip('/')}/sign", data=body, method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {service_token}"},
    )
    try:
        # The first request to a signer may load and decrypt its keystore.
        # Keep the operation fail-closed while allowing that bounded startup
        # cost to complete instead of turning it into a false 503.
        with urlopen(request, timeout=30) as response:
            result = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise SigningServiceUnavailable(f"Signing request rejected: {exc.code} {detail}") from exc
    except (URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise SigningServiceUnavailable("Signing service is unavailable") from exc
    required = {"signature", "address", "key_id", "protocol"}
    if not required.issubset(result):
        raise SigningServiceUnavailable("Signing service returned an incomplete response")
    return result

