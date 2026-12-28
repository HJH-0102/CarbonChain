"""Application-independent ZK-B corrected signer operation."""
from __future__ import annotations

from typing import Any, Callable

from zk_binding import (ZKBindingError, validate_source_binding, zk_binding_message,
                        sign_zk_binding)


def sign_request(*, request: dict[str, Any], policy: Any, private_key: bytes,
                 expected_policy_digest: str, chain_id: int, verifier_contract: str,
                 commitment: Callable[[str, int, int], int], now: int | None = None) -> dict[str, Any]:
    """Validate confidential source material then return public binding material."""
    if policy is None or policy.purpose != "business" or "zk.compliance.bind" not in policy.allowed_operations:
        raise PermissionError("ZK compliance binding requires an active business key")
    if request.get("role") != "business":
        raise PermissionError("certificate_issuer is not authorized for ZK compliance binding")
    if request.get("policyDigest") != expected_policy_digest:
        raise ZKBindingError("POLICY_MISMATCH")
    signed_at = request.get("signedAt")
    deadline = request.get("deadline")
    if not isinstance(signed_at, int) or not isinstance(deadline, int):
        raise ZKBindingError("INVALID_TIME")
    result = validate_source_binding(
        source_evidence_leaf=request["sourceEvidenceLeaf"],
        source_leaf_hash=request["sourceLeafHash"],
        source_leaf_index=request["sourceLeafIndex"],
        source_tree_size=request["sourceTreeSize"],
        source_audit_path=request["sourceAuditPath"],
        zk_salt_field=request["zkSaltField"],
        manifest=request["manifest"],
        requested_commitment=request["commitment"],
        manifest_digest_value=request["manifestDigest"],
        commitment=commitment,
    )
    message = zk_binding_message(
        manifest_digest_value=request["manifestDigest"],
        attestation_set_digest=request["attestationSetDigest"],
        package_id=request["packageId"], source_leaf_hash=result.source_leaf_hash,
        source_leaf_index=result.source_leaf_index, source_tree_size=result.source_tree_size,
        policy_digest=request["policyDigest"], commitment_value=request["commitment"],
        organization_id=request["organizationId"], key_id=request["keyId"],
        signed_at=signed_at, deadline=deadline,
        nonce=bytes.fromhex(request["nonce"].removeprefix("0x")),
    )
    signature = sign_zk_binding(private_key=private_key, chain_id=chain_id,
                                verifier_contract=verifier_contract, message=message)
    public_message = {key: ("0x" + value.hex() if isinstance(value, bytes) else value)
                      for key, value in message.items()}
    return {"protocol": "CarbonChain:ZKComplianceBinding:v1",
            "bindingVersion": "1", "message": public_message, "signature": signature,
            "keyId": request["keyId"], "organizationId": request["organizationId"]}
