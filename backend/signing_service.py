"""Loopback-only FastAPI process exposing the restricted signing contract."""
import os
import secrets
import json
from functools import lru_cache
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from config import (
    SIGNING_POLICY_PATH, SIGNING_SERVICE_HOST, SIGNING_SERVICE_PORT,
    SIGNING_SERVICE_TOKEN, EVIDENCE_SIGNING_CHAIN_ID,
    EVIDENCE_SIGNING_VERIFYING_CONTRACT, SIGNER_ORGANIZATION_ID,
    ZK_BINDING_POLICY_DIGEST, ZK_BINDING_CHAIN_ID, ZK_BINDING_VERIFIER,
)
from zk_poseidon import commitment as zk_commitment
from restricted_signer import RestrictedSigner, SigningPolicyError


class SignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str
    organization_id: str
    key_id: str
    chain_id: int
    contract_address: str
    payload: dict


class EvidenceSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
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
    nonce: str


class ZKComplianceSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organizationId: str
    keyId: str
    role: str
    packageId: str
    manifestDigest: str
    attestationSetDigest: str
    sourceEvidenceLeaf: dict
    sourceLeafHash: str
    sourceLeafIndex: int
    sourceTreeSize: int
    sourceAuditPath: list[str]
    zkSaltField: int
    manifest: dict
    commitment: int
    policyDigest: str
    signedAt: int
    deadline: int
    nonce: str


@lru_cache(maxsize=1)
def signer() -> RestrictedSigner:
    if not SIGNING_POLICY_PATH:
        raise RuntimeError("CARBONCHAIN_SIGNING_POLICY is required")
    return RestrictedSigner.from_file(SIGNING_POLICY_PATH)


def authorize(value: str | None):
    if not SIGNING_SERVICE_TOKEN:
        raise HTTPException(503, "Signing service credential is not configured")
    expected = f"Bearer {SIGNING_SERVICE_TOKEN}"
    if not value or not secrets.compare_digest(value, expected):
        raise HTTPException(401, "Invalid service credential")


app = FastAPI(title="CarbonChain Restricted Signing Service", docs_url=None, redoc_url=None)


@app.exception_handler(RequestValidationError)
async def redact_validation_error(_request: Request, _exc: RequestValidationError):
    # Signer requests contain confidential leaf material; never echo Pydantic's
    # default `input` field or request body in an error response.
    return JSONResponse(status_code=422, content={"detail": "INVALID_REQUEST"})


@app.get("/health")
def health():
    # Health probes must remain lightweight: decrypting every organization keystore
    # here makes Docker restart the signer while the service is otherwise ready.
    policy = json.loads(Path(SIGNING_POLICY_PATH).read_text(encoding="utf-8"))
    return {"status": "ok", "keys": len(policy.get("keys", []))}


@app.get("/registry")
def registry(authorization: str | None = Header(default=None)):
    authorize(authorization)
    return {"keys": signer().public_registry()}


@app.post("/sign")
def sign(request: SignRequest, authorization: str | None = Header(default=None)):
    authorize(authorization)
    try:
        return signer().sign(**request.model_dump())
    except SigningPolicyError as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/v1/sign/evidence-attestation")
def sign_evidence(request: EvidenceSignRequest, authorization: str | None = Header(default=None)):
    authorize(authorization)
    if EVIDENCE_SIGNING_CHAIN_ID is None or not EVIDENCE_SIGNING_VERIFYING_CONTRACT:
        raise HTTPException(503, "SIGNING_DOMAIN_NOT_CONFIGURED")
    if SIGNER_ORGANIZATION_ID is None or request.organization_code != SIGNER_ORGANIZATION_ID:
        raise HTTPException(403, "signer organization mismatch")
    try:
        nonce = bytes.fromhex(request.nonce.removeprefix("0x"))
        if len(nonce) != 32:
            raise ValueError("nonce must be 32 bytes")
        return signer().sign_evidence_semantic(
            **request.model_dump(exclude={"nonce"}), nonce=nonce,
            chain_id=EVIDENCE_SIGNING_CHAIN_ID,
            verifying_contract=EVIDENCE_SIGNING_VERIFYING_CONTRACT)
    except SigningPolicyError as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/v1/sign/zk-compliance-binding")
def sign_zk_compliance(request: ZKComplianceSignRequest,
                       authorization: str | None = Header(default=None)):
    authorize(authorization)
    if not ZK_BINDING_POLICY_DIGEST or ZK_BINDING_CHAIN_ID is None or not ZK_BINDING_VERIFIER:
        raise HTTPException(503, "ZK_BINDING_NOT_CONFIGURED")
    try:
        return signer().sign_zk_compliance_binding(
            request=request.model_dump(), expected_policy_digest=ZK_BINDING_POLICY_DIGEST,
            chain_id=ZK_BINDING_CHAIN_ID, verifier_contract=ZK_BINDING_VERIFIER,
            commitment=zk_commitment)
    except SigningPolicyError as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        # Do not include request material in error text or logs.
        raise HTTPException(422, str(exc)) from exc


if __name__ == "__main__":
    container_bind = os.getenv("CARBONCHAIN_SIGNING_SERVICE_ALLOW_CONTAINER_BIND", "false").lower() == "true"
    if SIGNING_SERVICE_HOST not in {"127.0.0.1", "::1", "localhost"} and not container_bind:
        raise RuntimeError("The signing service must bind to loopback")
    uvicorn.run(app, host=SIGNING_SERVICE_HOST, port=SIGNING_SERVICE_PORT, access_log=False)
