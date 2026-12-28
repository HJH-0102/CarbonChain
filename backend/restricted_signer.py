"""Restricted organization signer used by the isolated demo signing service."""
from __future__ import annotations

import hashlib
import json
from threading import Lock
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from eth_account import Account

from signing_protocol import (
    PROTOCOL, certificate_typed_data, operation_typed_data,
    recover_typed_data, sign_typed_data,
)
from signing.evidence_typed_data import EvidenceDomain, assertion_message, sign_evidence_assertion, recover_evidence_assertion
from zk_signer_endpoint import sign_request as sign_zk_request


class SigningPolicyError(PermissionError):
    pass


@dataclass(frozen=True)
class KeyPolicy:
    organization_id: str
    key_id: str
    purpose: str
    address: str
    keystore_path: Path
    passphrase_path: Path
    allowed_operations: frozenset[str]


class RestrictedSigner:
    def __init__(self, policies: list[KeyPolicy]):
        self._policies = {(item.organization_id, item.key_id): item for item in policies}
        self._private_keys: dict[tuple[str, str], bytes] = {}
        self._key_lock = Lock()

    @classmethod
    def from_file(cls, path: str | Path) -> "RestrictedSigner":
        policy_path = Path(path).resolve(strict=True)
        raw = json.loads(policy_path.read_text(encoding="utf-8"))
        if raw.get("version") != 1 or not isinstance(raw.get("keys"), list):
            raise SigningPolicyError("Unsupported signing policy")
        policies = []
        for item in raw["keys"]:
            keystore = (policy_path.parent / item["keystore"]).resolve(strict=True)
            passphrase = (policy_path.parent / item["passphrase_file"]).resolve(strict=True)
            if policy_path.parent not in keystore.parents or policy_path.parent not in passphrase.parents:
                raise SigningPolicyError("Signing material must remain under the policy directory")
            address = item.get("address")
            if not address:
                address = Account.from_key(
                    Account.decrypt(json.loads(keystore.read_text(encoding="utf-8")), passphrase.read_text(encoding="utf-8").strip())
                ).address
            policies.append(KeyPolicy(
                organization_id=item["organization_id"], key_id=item["key_id"],
                purpose=item["purpose"], address=address,
                keystore_path=keystore, passphrase_path=passphrase,
                allowed_operations=frozenset(item.get("allowed_operations", [])),
            ))
        return cls(policies)

    def public_registry(self) -> list[dict[str, Any]]:
        return [{
            "organization_id": policy.organization_id, "key_id": policy.key_id,
            "purpose": policy.purpose, "address": policy.address,
            "fingerprint": hashlib.sha256(policy.address.lower().encode("ascii")).hexdigest(),
            "protocol": PROTOCOL, "allowed_operations": sorted(policy.allowed_operations),
        } for policy in self._policies.values()]

    def _private_key(self, policy: KeyPolicy) -> bytes:
        cache_key = (policy.organization_id, policy.key_id)
        cached = self._private_keys.get(cache_key)
        if cached is not None:
            return cached
        with self._key_lock:
            cached = self._private_keys.get(cache_key)
            if cached is None:
                keystore = json.loads(policy.keystore_path.read_text(encoding="utf-8"))
                passphrase = policy.passphrase_path.read_text(encoding="utf-8").strip()
                cached = Account.decrypt(keystore, passphrase)
                recovered = Account.from_key(cached).address
                if recovered.lower() != policy.address.lower():
                    raise SigningPolicyError("Signer key does not match policy address")
                self._private_keys[cache_key] = cached
            return cached

    def sign(self, *, kind: str, organization_id: str, key_id: str, chain_id: int,
             contract_address: str, payload: dict[str, Any]) -> dict[str, str]:
        policy = self._policies.get((organization_id, key_id))
        if not policy:
            raise SigningPolicyError("No active key policy for organization and key")
        if kind == "operation":
            if policy.purpose != "business":
                raise SigningPolicyError("Key is not authorized for business operations")
            if payload.get("organization_id") != organization_id:
                raise SigningPolicyError("Payload organization does not match key policy")
            operation = payload.get("event_type")
            if operation not in policy.allowed_operations:
                raise SigningPolicyError("Operation is not authorized for this key")
            typed = operation_typed_data(chain_id=chain_id, contract_address=contract_address, payload=payload)
        elif kind == "certificate":
            if policy.purpose != "certificate_issuer" or "certificate.issue" not in policy.allowed_operations:
                raise SigningPolicyError("Key is not authorized for certificate issuance")
            if payload.get("issuer_organization_id") != organization_id:
                raise SigningPolicyError("Certificate issuer does not match key policy")
            typed = certificate_typed_data(chain_id=chain_id, contract_address=contract_address, payload=payload)
        else:
            raise SigningPolicyError("Unknown signing request kind")
        if payload.get("signer_key_id") != key_id:
            raise SigningPolicyError("Payload key id does not match key policy")

        signature = sign_typed_data(self._private_key(policy), typed)
        recovered = recover_typed_data(typed, signature)
        if recovered.lower() != policy.address.lower():
            raise SigningPolicyError("Signer self-verification failed")
        return {"signature": signature, "address": recovered, "key_id": key_id, "protocol": PROTOCOL}

    def sign_evidence_semantic(self, *, manifest_digest: str, package_id: str,
                               subject_type: str, subject_id: str, operation_id: str,
                               operation_type: str, evidence_version: int,
                               organization_code: str, key_id: str, purpose: str,
                               signed_at: int, deadline: int, nonce: bytes,
                               chain_id: int, verifying_contract: str) -> dict[str, str]:
        policy = self._policies.get((organization_code, key_id))
        if not policy or purpose not in policy.allowed_operations:
            raise SigningPolicyError("Evidence purpose is not authorized for this key")
        message = assertion_message(manifest_digest=manifest_digest, package_id=package_id,
            subject_type=subject_type, subject_id=subject_id, operation_id=operation_id,
            operation_type=operation_type, evidence_version=evidence_version,
            organization_code=organization_code, key_id=key_id, purpose=purpose,
            signed_at=signed_at, deadline=deadline, nonce=nonce)
        domain = EvidenceDomain(chain_id, verifying_contract)
        signature = sign_evidence_assertion(self._private_key(policy), domain, message)
        recovered = recover_evidence_assertion(domain, message, signature)
        if recovered.lower() != policy.address.lower():
            raise SigningPolicyError("Signer key self-verification failed")
        return {"signature": signature, "address": recovered, "key_id": key_id,
                "organization_code": organization_code, "purpose": purpose}

    def sign_zk_compliance_binding(self, *, request: dict[str, Any],
                                   expected_policy_digest: str, chain_id: int,
                                   verifier_contract: str, commitment) -> dict[str, Any]:
        policy = self._policies.get((request.get("organizationId"), request.get("keyId")))
        if policy is None:
            raise SigningPolicyError("No active key policy for organization and key")
        try:
            return sign_zk_request(
                request=request, policy=policy, private_key=self._private_key(policy),
                expected_policy_digest=expected_policy_digest, chain_id=chain_id,
                verifier_contract=verifier_contract, commitment=commitment)
        except PermissionError as exc:
            raise SigningPolicyError(str(exc)) from exc
