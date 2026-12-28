"""CarbonChain v1.0 — 双端系统 (企业端 + 监管端)
完整认证/审核/发证流程 — 部署于 Ubuntu 22.04 + Nginx + systemd
"""
import sys, os, json, logging, hashlib, time, uuid, secrets, base64
import re
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from copy import deepcopy
from threading import Event, Lock, Thread
from urllib.parse import parse_qs, quote, unquote, urlsplit
from contextlib import asynccontextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path
sys.path.insert(0, os.path.dirname(__file__))

from fastapi import FastAPI, Depends, HTTPException, Query, Request, Header, Cookie, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from sqlalchemy import and_, desc, func, or_
from pydantic import BaseModel, Field, ConfigDict, model_validator
from typing import Optional, List
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from config import *
from database import (ensure_local_v41_schema,
                      ensure_local_v42_columns, ensure_local_v43_regions,
                      get_db, engine, SessionLocal)
from models import (Enterprise, Battery, CarbonBlock, EmissionFactor, ZkpProof,
                    User, CertificateRequest, AuditLog, ChainOutbox,
                    ChainTransaction, ChainAnchor, ChainReceipt,
                    ChainAnchorIntent, ChainNetwork, ChainContractDeployment,
                    ChainReconciliationRun,
                    Factory, ProductionLine, ProductionBatch, Supplier,
                    MethodologyVersion, AIAnalysisRun, ConsortiumOrganization,
                    ConsortiumNode, SupplyChainRecord, RegulatorSecurityKey,
                    RegulatorSecurityChallenge, OrganizationSigningKey,
                    SignedBusinessOperation, CertificateVersion,
                    CertificateStatusEvent,
                    Organization, EvidenceSeries, EvidencePackage, EvidenceAttestation,
                    EvidenceAttestationRequirement, OrganizationSigningKey,
                    OrganizationSigningKeyPurpose,
                    Base as DBBase)
from carbon_calculator import calculator, _validate_activity_inputs
from crypto_module import hash_chain
from zk_carbon_service import generate_carbon_intensity_lte25_proof
from middleware import (RequestTimingMiddleware, LoginRateLimitMiddleware,
                        SecurityHeadersMiddleware, api_response)
from auth import (hash_password, verify_password, create_token, decode_token,
                  regulator_permissions)
from certificate import generate_certificate, generate_certificate_label
from certificate_signing import prepare_signed_certificate_version
from certificate_evidence_integration import integrate_issued_certificate
from signing_protocol import certificate_typed_data, recover_typed_data, typed_data_for_json, sha256_digest
from identifiers import (create_battery_passport_number, create_production_batch_number,
                         identifier_kind)
from mfa import (consume_recovery_code, encrypt_secret, generate_enrollment,
                 generate_recovery_codes, verify_totp)
def db_stats(db=None):
    owns_session = db is None
    db = db or SessionLocal()
    result = {
        "users": db.query(User).count(), "enterprises": db.query(Enterprise).count(),
        "batteries": db.query(Battery).count(), "certificates": db.query(CertificateRequest).count(),
        "signed_certificates": db.query(CertificateVersion).count(),
    }
    if owns_session:
        db.close()
    return result
from intelligence import (analysis_payload, analyze_battery,
                          ensure_simulated_context, manufacturing_context)
from supply_chain import (DEFAULT_SUPPLY_CHAIN_ROLE, SUPPLY_CHAIN_ROLES,
                          public_roles, role_definition)
from public_factor_catalog import ensure_public_factor_catalog
from regions import REGION_DATA_VERSION, region_options, resolve_region, resolve_region_names
from conformity import (METHODOLOGY_BASIS, METHODOLOGY_BOUNDARY,
                        METHODOLOGY_VERSION, rejection_comment, rule_conformity,
                        stage_rule_conformity)
from business_signing import (ROLE_EVENT, ROLE_ORGANIZATION, prepare_certificate_status,
                              prepare_operation, prepare_responsibility_transfer,
                              release_operation)
from evidence.verification_bundle import (
    VerificationExportError, export_verification_bundle, production_trust_profile,
)
from organization_signing import SigningServiceUnavailable

# Demo enterprise accounts are intentionally shared test identities.  This is
# only exposed to the authenticated super-admin enterprise management view;
# normal and newly registered accounts never expose credentials.
DEMO_ENTERPRISE_PASSWORD = "demo123456"
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from presentation import observe_network
from evidence.attestation_service import (EvidenceSigningSnapshot, accept_attestation,
                                           materialize_requirements)
from evidence.adapters import CarbonEvidenceBuilder
from evidence.orchestration import attest_package
from evidence.handover_service import create_trusted_handover
from evidence.errors import EvidenceProtocolError
from signing.evidence_typed_data import production_domain
from signing.signer_router import (EvidenceSigningRequest, SignerRouter, SignerRouterError,
                                    make_http_route)
from signing.key_lifecycle import key_valid_at

CANONICAL_CARBON_SCHEMA_DIGEST = "sha256:4c37700045a7e03fb6f14a5cb158b763f4e6d6cbf68dcff53f924c87a9f22aef"


def _canonical_carbon_evidence_package(db: Session, battery_id: str):
    """Resolve only the frozen Carbon Evidence source for a ZK proof."""
    candidates = (db.query(EvidencePackage)
                  .join(EvidenceSeries, EvidenceSeries.series_id == EvidencePackage.series_id)
                  .filter(EvidencePackage.status == "FINALIZED",
                          EvidenceSeries.subject_id == battery_id,
                          EvidenceSeries.operation_type == "carbon.calculation")
                  .order_by(EvidencePackage.created_at.desc()).all())
    for package in candidates:
        manifest = package.manifest_json or {}
        subject = manifest.get("subject") or {}
        schema = manifest.get("schema") or {}
        operation = manifest.get("operation") or {}
        if (subject.get("type") == "battery" and subject.get("id") == battery_id
                and schema.get("id") == "cc-carbon-evidence"
                and str(schema.get("version")) == "2"
                and schema.get("digest") == CANONICAL_CARBON_SCHEMA_DIGEST
                and operation.get("type") == "carbon.calculation"):
            return package
    return None

logging.basicConfig(level=getattr(logging, LOG_LEVEL), format=LOG_FORMAT)
logger = logging.getLogger("carbonchain")


def _json_safe_decimal(value):
    """Serialize Decimal without passing through binary floating point."""
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, dict):
        return {key: _json_safe_decimal(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_safe_decimal(item) for item in value]
    return value

DEFAULT_CERTIFICATE_TEMPLATE_KEY = "carbonchain-standard-cn"
DEFAULT_CERTIFICATE_TEMPLATE_VERSION = "CN-2026.1"
_regulator_dashboard_lock = Lock()
_regulator_dashboard_snapshot = None


def _enterprise_certificate_template(db: Session, enterprise_id: str) -> tuple[str, str]:
    """Return the approved enterprise template identity for certificate provenance."""
    enterprise = db.query(Enterprise).filter(Enterprise.enterprise_id == enterprise_id).first()
    if not enterprise:
        return DEFAULT_CERTIFICATE_TEMPLATE_KEY, DEFAULT_CERTIFICATE_TEMPLATE_VERSION
    return (
        enterprise.certificate_template_key or DEFAULT_CERTIFICATE_TEMPLATE_KEY,
        enterprise.certificate_template_version or DEFAULT_CERTIFICATE_TEMPLATE_VERSION,
    )


def _allocate_battery_passport_number(db: Session, enterprise_id: str) -> str:
    """Allocate the immutable internal record key before certificate issuance.

    The key is promoted to the public carbon-passport number only when the
    certificate is signed. It is never regenerated after creation.
    """
    for _ in range(5):
        candidate = create_battery_passport_number(enterprise_id)
        if not db.query(Battery.id).filter(Battery.battery_id == candidate).first():
            return candidate
    raise HTTPException(503, "电池护照编号分配繁忙，请稍后重试")


app = FastAPI(
    title="CarbonChain - Battery Carbon Passport",
    version=APP_VERSION,
    docs_url="/docs" if ENABLE_DOCS else None,
    redoc_url="/redoc" if ENABLE_DOCS else None,
    openapi_url="/openapi.json" if ENABLE_DOCS else None,
)

app.add_middleware(RequestTimingMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(LoginRateLimitMiddleware)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=TRUSTED_HOSTS)
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-Request-ID",
                   "X-CarbonChain-Key-Challenge", "X-CarbonChain-Key-Signature"],
)



def startup():
    if IS_PRODUCTION and DEMO_REGULATOR_AUTH_BYPASS:
        raise RuntimeError("regulator key bypass is forbidden in production")
    if not IS_PRODUCTION:
        DBBase.metadata.create_all(bind=engine)
        ensure_local_v41_schema()
        ensure_local_v42_columns()
        ensure_local_v43_regions()
        DBBase.metadata.create_all(bind=engine)
    logger.info("数据库表已初始化")

    db = SessionLocal()
    ent_count = db.query(Enterprise).count()
    bat_count = db.query(Battery).count()
    logger.info("当前数据: 企业=%d 电池=%d", ent_count, bat_count)
    db.close()

    logger.info("跳过演示数据填充；业务数据由正常应用流程创建")

    db = SessionLocal()
    # Production startup is read-only. Demo context, location backfills, default
    # assignments and factor catalog seeding belong to explicit migrations or the
    # isolated demo reset command; they must never rewrite business data on restart.
    if not IS_PRODUCTION:
        ensure_simulated_context(db)
        sync_demo_location_defaults(db)
        ensure_stage_assignments(db)
        ensure_public_factor_catalog(db, calculator.FACTORS)
    db.close()

    # 检查证书是否过期 — 定时扫描，过期自动标记
    check_db = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        expired = check_db.query(CertificateRequest).filter(
            CertificateRequest.status == "approved",
            CertificateRequest.expiry_date != None,
            CertificateRequest.expiry_date < now
        ).all()
        for cr in expired:
            cr.status = "expired"
            bat = check_db.query(Battery).filter(Battery.battery_id == cr.battery_id).first()
            if bat:
                bat.certificate_id = None
        if expired:
            check_db.commit()
            logger.info("证书过期检查: %d 份证书已过期", len(expired))
    except Exception as e:
        logger.warning("证书过期检查跳过: %s", e)
    finally:
        check_db.close()

    stats = db_stats()
    logger.info("CarbonChain v%s started | enterprises=%d batteries=%d records=%d", APP_VERSION, stats.get("enterprises",0), stats.get("batteries",0), stats.get("blocks",0))


@asynccontextmanager
async def lifespan(_app: FastAPI):
    startup()
    dashboard_stop = Event()
    dashboard_thread = None
    if IS_PRODUCTION:
        # Warm the snapshot before accepting traffic. Subsequent refreshes run
        # independently of regulator sessions, so login only reads cached data.
        _refresh_regulator_dashboard_snapshot()
        dashboard_thread = Thread(
            target=_regulator_dashboard_refresh_loop,
            args=(dashboard_stop,),
            name="regulator-dashboard-refresh",
            daemon=True,
        )
        dashboard_thread.start()
    try:
        yield
    finally:
        dashboard_stop.set()
        if dashboard_thread:
            dashboard_thread.join(timeout=min(DASHBOARD_REFRESH_SECONDS + 1, 5))


app.router.lifespan_context = lifespan



def get_current_user(
    request: Request,
    authorization: str = Header(None),
    session_token: str = Cookie(None, alias=SESSION_COOKIE_NAME),
    csrf_cookie: str = Cookie(None, alias=CSRF_COOKIE_NAME),
    csrf_header: str = Header(None, alias="X-CSRF-Token"),
    db: Session = Depends(get_db),
) -> User:
    if not authorization and not session_token:
        raise HTTPException(401, "未提供认证凭据")
    if not authorization and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        if not csrf_cookie or not csrf_header or not secrets.compare_digest(csrf_cookie, csrf_header):
            raise HTTPException(403, "CSRF 校验失败")
    raw = authorization or f"Bearer {session_token}"
    payload = decode_token(raw)
    if not payload:
        raise HTTPException(401, "Token无效或已过期")
    user = db.get(User, int(payload["sub"]))
    if not user or not user.active or int(payload.get("ver", 0)) != user.auth_version:
        raise HTTPException(401, "用户不存在")
    return user

def require_role(role: str):
    def checker(user: User = Depends(get_current_user)):
        if user.role != role:
            raise HTTPException(403, f"需要{role}权限")
        return user
    return checker


def _regulator_scope(user: User) -> str:
    if user.regulator_scope:
        return user.regulator_scope
    if user.username == "admin":
        return "super_admin"
    if user.username in {"admin2", "regulator02"}:
        return "lifecycle_auditor"
    return "certificate_auditor"


def require_permission(permission: str, *, require_mfa: bool = False):
    def checker(user: User = Depends(get_current_user)):
        if user.role != "regulator" or permission not in regulator_permissions(_regulator_scope(user)):
            raise HTTPException(403, "当前监管岗位无此操作权限")
        if require_mfa and not user.mfa_enabled:
            raise HTTPException(403, "此高风险操作要求超级管理员先启用多因素认证")
        return user
    return checker


REGULATOR_KEY_OPERATIONS = {
    "regulator_account_create",
    "regulator_account_status",
}
REGULATOR_KEY_CHALLENGE_SECONDS = 120


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError("empty base64url value")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _validate_p256_jwk(jwk: dict) -> tuple[dict, ec.EllipticCurvePublicKey, str]:
    """Validate and canonicalize the only public-key format accepted by the demo UKey flow."""
    if not isinstance(jwk, dict) or set(jwk) != {"kty", "crv", "x", "y"}:
        raise HTTPException(400, "监管密钥公钥格式无效")
    if jwk["kty"] != "EC" or jwk["crv"] != "P-256":
        raise HTTPException(400, "仅支持 P-256 监管签名密钥")
    try:
        x = _b64url_decode(jwk["x"])
        y = _b64url_decode(jwk["y"])
        if len(x) != 32 or len(y) != 32:
            raise ValueError("unexpected coordinate length")
        public_key = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
        ).public_key()
    except (ValueError, TypeError, KeyError):
        raise HTTPException(400, "监管密钥公钥参数无效")
    canonical = {name: jwk[name] for name in ("kty", "crv", "x", "y")}
    fingerprint = "sha256:" + hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return canonical, public_key, fingerprint


def _verify_regulator_key_proof(
    db: Session,
    user: User,
    operation: str,
    challenge_id: str | None,
    signature: str | None,
) -> None:
    """Consume a signed, short-lived challenge before a high-risk regulator action."""
    if DEMO_REGULATOR_AUTH_BYPASS:
        _add_audit(db, user.id, "regulator_key_demo_bypass", operation,
                   "演示模式：登录监管账号默认通过数字密钥认证")
        return
    if not challenge_id or not signature:
        raise HTTPException(403, "此操作需要监管数字密钥签名确认")
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    challenge = db.get(RegulatorSecurityChallenge, challenge_id)
    if (
        not challenge
        or challenge.user_id != user.id
        or challenge.operation != operation
        or challenge.used_at is not None
        or challenge.expires_at < now
    ):
        raise HTTPException(403, "监管数字密钥挑战无效、已过期或已使用")
    key = db.get(RegulatorSecurityKey, challenge.key_id)
    if not key or key.user_id != user.id or not key.active:
        raise HTTPException(403, "监管数字密钥不可用")
    try:
        _, public_key, _ = _validate_p256_jwk(key.public_key_jwk)
        raw_signature = _b64url_decode(signature)
        if len(raw_signature) != 64:
            raise ValueError("invalid raw P-256 signature")
        der_signature = encode_dss_signature(
            int.from_bytes(raw_signature[:32], "big"), int.from_bytes(raw_signature[32:], "big")
        )
        public_key.verify(
            der_signature, _b64url_decode(challenge.challenge), ec.ECDSA(hashes.SHA256())
        )
    except (InvalidSignature, ValueError, TypeError):
        raise HTTPException(403, "监管数字密钥签名校验失败")

    # Commit immediately so the proof cannot be replayed even if the business operation later fails.
    challenge.used_at = now
    key.last_used_at = now
    _add_audit(db, user.id, "regulator_key_verify", operation,
               f"监管数字密钥已验签: {key.fingerprint}")
    db.commit()


def _session_user_payload(user: User) -> dict:
    scope = _regulator_scope(user) if user.role == "regulator" else None
    return {
        "id": user.id, "username": user.username, "role": user.role,
        "enterprise_name": user.enterprise_name, "enterprise_id": user.enterprise_id,
        "region": user.region,
        "province": user.province, "city": user.city, "district": user.district,
        "street": user.street,
        "supply_chain_role": user.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE,
        "approved": user.approved, "active": user.active,
        "mfa_enabled": user.mfa_enabled,
        "mfa_setup_required": False,
        "regulator_auth_demo_bypass": DEMO_REGULATOR_AUTH_BYPASS and user.role == "regulator",
        "regulator_scope": scope,
        "permissions": sorted(regulator_permissions(scope)) if scope else [],
    }



class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str
    password: str
    otp: str = Field("", max_length=32)

class MfaConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    secret: str = Field(..., min_length=16, max_length=64)
    otp: str = Field(..., min_length=6, max_length=8)

class MfaDisableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    otp: str = Field(..., min_length=6, max_length=32)


class RegulatorSecurityKeyBindRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key_name: str = Field("软件监管密钥", min_length=2, max_length=96)
    public_key_jwk: dict


class RegulatorSecurityKeyChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operation: str = Field(..., pattern="^(regulator_account_create|regulator_account_status)$")

class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(..., min_length=3)
    password: str = Field(..., min_length=10, max_length=128)
    enterprise_name: str = Field(..., min_length=2)
    contact_email: str = ""
    region: str = Field("华东地区", min_length=2, max_length=64)
    province: str = Field("江苏省", min_length=2, max_length=32)
    city: str = Field("常州市", min_length=2, max_length=32)
    district: str = Field("新北区", min_length=2, max_length=32)
    province_code: str = Field("", max_length=12)
    city_code: str = Field("", max_length=12)
    district_code: str = Field("", max_length=12)
    street: str = Field("", max_length=128)
    supply_chain_role: str = Field(DEFAULT_SUPPLY_CHAIN_ROLE, pattern="^(battery_manufacturer|material_supplier|logistics_provider|operating_enterprise|second_life_enterprise|recycler)$")


class RegulatorAccountCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operator_id: str = Field(..., min_length=8, max_length=64, pattern=r"^[A-Za-z0-9]+$")
    password: str = Field(..., min_length=8, max_length=128)
    operator_name: str = Field(..., min_length=2, max_length=128)
    institution: str = Field(..., min_length=2, max_length=128)
    regulator_scope: str = Field(..., pattern="^(certificate_auditor|lifecycle_auditor)$")


class RegulatorAccountStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    active: bool


class EnterpriseStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    active: bool

class SupplyChainRecordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    battery_id: str = Field(..., min_length=5, max_length=64)
    declared_carbon_kg: Decimal = Field(..., gt=0)
    activity_data: dict = Field(default_factory=dict)
    evidence_reference: str = Field("", max_length=256)

    @model_validator(mode="after")
    def reject_float_activity_inputs(self):
        def walk(value):
            if isinstance(value, float):
                raise ValueError("authoritative carbon inputs must be decimal strings")
            if isinstance(value, dict):
                for child in value.values(): walk(child)
            elif isinstance(value, list):
                for child in value: walk(child)
        walk(self.activity_data)
        return self

class StageAuditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str = Field(..., pattern="^(approve|reject)$")
    comment: str = Field("", max_length=500)

class StageAssignmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assignments: dict[str, str]

class ResponsibilityTransferRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    to_role: str = Field(..., pattern="^(logistics_provider|operating_enterprise|second_life_enterprise|recycler)$")
    evidence_reference: str = Field(..., min_length=3, max_length=256)

class BatteryUploadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    battery_type: str = "NCM523"
    capacity_kwh: Decimal = Field(Decimal("50"), gt=0)
    valid_years: int = Field(6, ge=1, le=10)
    materials: dict = Field(default_factory=dict)
    manufacturing: dict = Field(default_factory=dict)
    transport: dict = Field(default_factory=dict)
    usage: dict = Field(default_factory=dict)
    recycling: dict = Field(default_factory=dict)
    evidence_reference: str = Field("", max_length=256)

    @model_validator(mode="after")
    def reject_float_nested_inputs(self):
        try:
            _validate_activity_inputs({
                "capacity_kwh": self.capacity_kwh,
                "materials": self.materials,
                "manufacturing": self.manufacturing,
                "transport": self.transport,
                "usage": self.usage,
                "recycling": self.recycling,
            }, {})
        except TypeError as exc:
            raise ValueError(str(exc)) from exc
        return self

class AuditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: int
    action: str = Field(..., pattern="^(approve|reject)$")
    comment: str = ""


class EvidenceAttestationRequest(BaseModel):
    """The public API accepts only the policy action; all signing fields are server-owned."""
    model_config = ConfigDict(extra="forbid")
    purpose: str = Field(..., pattern=r"^(evidence\.assert|handover\.offer|handover\.accept|certificate\.issue|certificate\.status)$")


def _evidence_signer_router() -> SignerRouter:
    return SignerRouter({
        code: make_http_route(code, url, token)
        for code, (url, token) in SIGNER_ROUTE_CONFIG.items()
        if url and token
    })


def _certificate_attestation_authorized(user: User, organization: Organization) -> bool:
    return (
        organization.code == "ORG-REGULATOR"
        and user.role == "regulator"
        and "certificate:audit" in regulator_permissions(_regulator_scope(user))
    )


def _is_expected_attestation_race(exc: IntegrityError) -> bool:
    detail = str(getattr(exc, "orig", exc)).lower()
    return (
        "uq_evidence_attestation_scope" in detail
        or "uq_evidence_attestation_nonce" in detail
        or ("evidence_attestations" in detail and "unique" in detail)
    )


def _winning_attestation(package_id: str, organization_id: str, purpose: str):
    winner_db = SessionLocal()
    try:
        return winner_db.query(EvidenceAttestation).filter_by(
            package_id=package_id, organization_id=organization_id,
            purpose=purpose, status="VALID").one_or_none()
    finally:
        winner_db.close()


def _evidence_http_error(exc: Exception) -> HTTPException:
    if isinstance(exc, SignerRouterError):
        logger.exception("EvidenceAttestation signer request failed")
        return HTTPException(502, "组织签名服务不可用")
    logger.exception("EvidenceAttestation processing failed")
    return HTTPException(422, "EvidenceAttestation 请求无效")


@app.post("/api/evidence/{package_id}/attestations")
def create_evidence_attestation(
    package_id: str,
    req: EvidenceAttestationRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """TX1 -> external signer -> TX2. No database session spans the HTTP call."""
    if not user.active or not user.approved:
        raise HTTPException(403, "用户无权发起签名")
    if not user.organization_id:
        raise HTTPException(403, "用户未绑定组织")
    organization = db.get(Organization, user.organization_id)
    if not organization or organization.status != "ACTIVE":
        raise HTTPException(403, "签名组织未激活")
    if req.purpose in {"certificate.issue", "certificate.status"} and not _certificate_attestation_authorized(user, organization):
        raise HTTPException(403, "当前监管账号无证书签名权限")
    try:
        domain = production_domain(EVIDENCE_SIGNING_CHAIN_ID, EVIDENCE_SIGNING_VERIFYING_CONTRACT)
    except Exception as exc:
        raise HTTPException(503, "SIGNING_DOMAIN_NOT_CONFIGURED") from exc

    tx1_snapshot = None
    signer_request = None
    try:
        package = db.query(EvidencePackage).filter_by(package_id=package_id).with_for_update().one_or_none()
        if not package:
            raise HTTPException(404, "EvidencePackage 不存在")
        existing = db.query(EvidenceAttestation).filter_by(
            package_id=package_id, organization_id=organization.id, purpose=req.purpose,
            status="VALID").one_or_none()
        if existing:
            db.rollback()
            return api_response(data={"attestation_id": existing.attestation_id,
                                      "package_id": package_id, "status": existing.status,
                                      "idempotent": True})
        if package.status != "PREPARED":
            raise HTTPException(409, "EvidencePackage 必须处于 PREPARED")
        requirements = materialize_requirements(db, package_id)
        requirement = next((row for row in requirements
                            if row.organization_id == organization.id and row.purpose == req.purpose), None)
        if not requirement:
            raise HTTPException(403, "当前用户不满足该 EvidenceAttestation 要求")

        keys = (db.query(OrganizationSigningKey)
                .filter_by(organization_id=organization.id, key_role=requirement.key_role, status="ACTIVE")
                .all())
        now = datetime.now(timezone.utc)
        keys = [key for key in keys
                if db.query(OrganizationSigningKeyPurpose).filter_by(
                    signing_key_id=key.id, purpose=requirement.purpose).first()
                and key_valid_at(key, now)]
        if len(keys) != 1:
            raise HTTPException(409, "没有唯一有效的组织签名密钥")
        key = keys[0]
        nonce = secrets.token_bytes(32)
        signed_at = now
        deadline = now + timedelta(seconds=EVIDENCE_ATTESTATION_TTL_SECONDS)
        manifest = package.manifest_json
        if not manifest or not package.manifest_digest:
            raise HTTPException(409, "EvidencePackage manifest 不完整")
        tx1_snapshot = EvidenceSigningSnapshot(
            requirement_id=requirement.id, organization_id=organization.id,
            signing_key_id=key.id, purpose=requirement.purpose,
            manifest_digest=package.manifest_digest, signed_at=signed_at,
            deadline=deadline, nonce=nonce, domain=domain)
        signer_request = EvidenceSigningRequest(
            manifest_digest="sha256:" + package.manifest_digest.hex(),
            package_id=manifest["package_id"], subject_type=manifest["subject"]["type"],
            subject_id=manifest["subject"]["id"], operation_id=manifest["operation"]["id"],
            operation_type=manifest["operation"]["type"],
            evidence_version=manifest["evidence"]["version"],
            organization_code=organization.code, key_id=key.key_id,
            purpose=requirement.purpose, signed_at=int(signed_at.timestamp()),
            deadline=int(deadline.timestamp()), nonce=nonce)
        db.commit()
    except HTTPException:
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        raise _evidence_http_error(exc) from exc
    finally:
        db.close()

    try:
        result = _evidence_signer_router().sign_evidence_attestation(signer_request, domain)
        signature = result["signature"]
    except Exception as exc:
        raise _evidence_http_error(exc) from exc

    tx2 = SessionLocal()
    try:
        accepted = accept_attestation(tx2, package_id=package_id,
                                      snapshot=tx1_snapshot, signature=signature)
        tx2.commit()
        return api_response(data={"attestation_id": accepted.attestation_id,
                                  "package_id": package_id, "status": accepted.status,
                                  "package_status": tx2.get(EvidencePackage, package_id).status})
    except EvidenceProtocolError as exc:
        tx2.rollback()
        raise HTTPException(409, str(exc)) from exc
    except IntegrityError as exc:
        tx2.rollback()
        if not _is_expected_attestation_race(exc):
            raise HTTPException(500, "EvidenceAttestation persistence failed") from exc
        winner = _winning_attestation(package_id, tx1_snapshot.organization_id, tx1_snapshot.purpose)
        if winner:
            return api_response(data={"attestation_id": winner.attestation_id,
                                      "package_id": package_id, "status": winner.status,
                                      "idempotent": True})
        raise HTTPException(409, "ATTESTATION_CONFLICT") from exc
    except Exception as exc:
        tx2.rollback()
        raise _evidence_http_error(exc) from exc
    finally:
        tx2.close()


def _iso_datetime(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _hex_bytes(value):
    return "0x" + bytes(value).hex() if value is not None else None


def _evidence_chain_payload(db: Session, package: EvidencePackage) -> dict:
    """Build the public package view from trusted persisted chain state only."""
    intent = db.query(ChainAnchorIntent).filter_by(package_id=package.package_id).one_or_none()
    chain = {
        "status": "NOT_CREATED",
        "intentId": intent.id if intent else None,
        "eligibilityStatus": intent.eligibility_status if intent else None,
        "blockReasonCode": intent.block_reason_code if intent else None,
        "chainId": int(intent.domain_chain_id) if intent and intent.domain_chain_id is not None else None,
        "networkId": None,
        "networkKey": None,
        "contractAddress": _hex_bytes(intent.domain_verifying_contract) if intent else None,
        "contractName": None,
        "contractVersion": None,
        "transactionHash": None,
        "blockNumber": None,
        "confirmedAt": None,
        "observedAt": None,
    }
    if not intent:
        return chain

    outbox = db.query(ChainOutbox).filter_by(intent_id=intent.id).one_or_none()
    transaction = None
    receipt = None
    anchor = None
    if outbox:
        transaction = db.query(ChainTransaction).filter_by(outbox_id=outbox.id).one_or_none()
        if outbox.status in {"CONFLICT", "MANUAL_REVIEW"}:
            chain["status"] = outbox.status
        elif outbox.status in {"PENDING", "LEASED", "SIGNED", "RETRY_WAIT"}:
            chain["status"] = "PENDING"
        elif outbox.status == "SUBMITTED":
            chain["status"] = "SUBMITTED"
        elif outbox.status == "CONFIRMED":
            chain["status"] = "CONFIRMED"
        else:
            chain["status"] = outbox.status
        chain["outboxId"] = outbox.id
        chain["lastErrorCode"] = outbox.last_error_code
    else:
        chain["status"] = "PENDING" if intent.eligibility_status == "READY" else "MANUAL_REVIEW"
        chain["outboxId"] = None
        chain["lastErrorCode"] = intent.block_reason_code

    if transaction:
        receipt = db.query(ChainReceipt).filter_by(transaction_id=transaction.id).one_or_none()
        anchor = db.query(ChainAnchor).filter_by(transaction_id=transaction.id).one_or_none()
        chain["networkId"] = transaction.network_id
        chain["deploymentId"] = transaction.deployment_id
        chain["transactionHash"] = _hex_bytes(transaction.tx_hash)
        if receipt:
            chain["blockNumber"] = int(receipt.block_number)
            chain["confirmedAt"] = _iso_datetime(receipt.observed_at)
        if anchor:
            chain["observedAt"] = _iso_datetime(anchor.observed_at)

    network_id = chain["networkId"] or CHAIN_V4_NETWORK_ID
    deployment_id = chain.get("deploymentId") or CHAIN_V4_DEPLOYMENT_ID
    if network_id:
        network = db.get(ChainNetwork, network_id)
        if network:
            chain["networkId"] = network.id
            chain["networkKey"] = network.network_key
            chain["chainId"] = int(network.chain_id)
    if deployment_id:
        deployment = db.get(ChainContractDeployment, deployment_id)
        if deployment and (not network_id or deployment.network_id == network_id):
            chain["contractAddress"] = _hex_bytes(deployment.contract_address)
            chain["contractName"] = deployment.contract_name
            chain["contractVersion"] = deployment.contract_version
    return chain


@app.get("/api/evidence/verification/trust-profile")
def get_verifier_trust_profile(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Export the deterministic public production verification trust root."""
    try:
        return production_trust_profile(db)
    except VerificationExportError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/evidence/{package_id}/verification-bundle")
def get_verification_bundle(
    package_id: str,
    mode: str = Query("FULL", pattern="^(FULL|SELECTIVE)$"),
    path: list[str] | None = Query(None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Export immutable evidence in the frozen VerificationBundleV1 format."""
    package = db.query(EvidencePackage).filter_by(package_id=package_id).one_or_none()
    if not package:
        raise HTTPException(404, "EvidencePackage 不存在")
    if user.role != "regulator" and package.origin_organization_id != user.organization_id:
        raise HTTPException(403, "无权导出该 EvidencePackage")
    try:
        return export_verification_bundle(db, package_id, mode=mode, paths=path)
    except VerificationExportError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/evidence/{package_id}")
def get_evidence_package(
    package_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return off-chain evidence and chain delivery state as separate machines."""
    package = db.query(EvidencePackage).filter_by(package_id=package_id).one_or_none()
    if not package:
        raise HTTPException(404, "EvidencePackage 不存在")
    if user.role != "regulator" and package.origin_organization_id != user.organization_id:
        raise HTTPException(403, "无权查看该 EvidencePackage")
    return api_response(data={
        "packageId": package.package_id,
        "evidenceStatus": package.status,
        "chain": _evidence_chain_payload(db, package),
    })



@app.post("/api/auth/login")
def login(req: LoginRequest, response: Response, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == req.username).first()
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(401, "用户名或密码错误")
    if not user.active:
        raise HTTPException(403, "账号已停用，请联系平台管理员")

    if user.role == "enterprise" and not user.approved:
        return api_response(success=False, error="企业账号尚未通过审核")

    if user.mfa_enabled:
        accepted = bool(req.otp and verify_totp(user.mfa_secret_encrypted, req.otp))
        if not accepted and req.otp:
            accepted, remaining = consume_recovery_code(req.otp, user.mfa_recovery_hashes or [])
            if accepted:
                user.mfa_recovery_hashes = remaining
                db.commit()
        if not accepted:
            return api_response(success=False, error="MFA_REQUIRED")

    token = create_token(user.id, user.role, user.enterprise_id, user.auth_version)
    csrf_token = secrets.token_urlsafe(32)
    cookie_options = {
        "secure": COOKIE_SECURE,
        "samesite": "lax",
        "path": "/",
        "max_age": JWT_EXPIRE_MINUTES * 60,
    }
    response.set_cookie(SESSION_COOKIE_NAME, token, httponly=True, **cookie_options)
    response.set_cookie(CSRF_COOKIE_NAME, csrf_token, httponly=False, **cookie_options)
    return api_response(data={"user": _session_user_payload(user)}, message="登录成功")


@app.post("/api/auth/logout")
def logout(response: Response, user: User = Depends(get_current_user)):
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(CSRF_COOKIE_NAME, path="/")
    return api_response(message="已退出登录")


@app.post("/api/auth/register")
def register(req: RegisterRequest, db: Session = Depends(get_db)):
    if db.query(User).filter(User.username == req.username).first():
        return api_response(success=False, error="用户名已存在")

    resolved_region = resolve_region(req.province_code, req.city_code, req.district_code)
    if not resolved_region:
        resolved_region = resolve_region_names(req.province, req.city, req.district)
    if not resolved_region:
        raise HTTPException(422, "省、市、区县不属于同一行政区或尚未纳入当前行政区数据版本")

    eid = f"ENT_{uuid.uuid4().hex[:8].upper()}"
    organization = db.query(Organization).filter_by(
        code=ROLE_ORGANIZATION[req.supply_chain_role]
    ).one_or_none()
    user = User(username=req.username, password_hash=hash_password(req.password),
                role="enterprise", enterprise_id=eid, enterprise_name=req.enterprise_name,
                region=resolved_region["district"],
                province=resolved_region["province"], city=resolved_region["city"],
                district=resolved_region["district"], street=req.street,
                province_code=resolved_region["province_code"], city_code=resolved_region["city_code"],
                district_code=resolved_region["district_code"],
                data_quality="self_declared", source_type="registration", verification_level="unverified",
                contact_email=req.contact_email, supply_chain_role=req.supply_chain_role,
                organization_id=organization.id if organization else None,
                approved=False)
    db.add(user)
    db.flush()
    role_label = role_definition(req.supply_chain_role)["label"]
    _add_audit(db, user.id, "register", eid, f"企业注册: {req.enterprise_name} ({role_label})")
    db.commit()
    return api_response(data={"enterprise_id": eid, "enterprise_name": req.enterprise_name,
                              "supply_chain_role": req.supply_chain_role,
                              "region_data_version": REGION_DATA_VERSION},
                        message="注册成功，等待监管审核")


@app.get("/api/regions")
def administrative_regions(parent_code: str = Query("", max_length=12)):
    """Return the versioned region tree used by registration and map aggregation."""
    return api_response(data={"version": REGION_DATA_VERSION, "items": region_options(parent_code)})


@app.get("/api/public/supply-chain-roles")
def supply_chain_roles():
    return api_response(data=public_roles())


@app.get("/api/regulator/accounts")
def regulator_accounts(
    user: User = Depends(require_permission("regulator:manage")),
    db: Session = Depends(get_db),
):
    accounts = db.query(User).filter(User.role == "regulator").order_by(User.created_at).all()
    return api_response(data=[{
        "id": account.id, "username": account.username,
        "display_name": account.enterprise_name or account.operator_name or account.username,
        "operator_name": account.operator_name or account.enterprise_name or account.username,
        "operator_id": account.operator_id or account.username,
        "institution": account.regulator_institution or "未登记",
        "regulator_scope": _regulator_scope(account), "active": account.active,
        "mfa_enabled": account.mfa_enabled,
        "created_at": account.created_at.isoformat() if account.created_at else None,
    } for account in accounts])


@app.post("/api/regulator/accounts")
def create_regulator_account(
    req: RegulatorAccountCreateRequest,
    user: User = Depends(require_permission("regulator:manage")),
    key_challenge: str | None = Header(None, alias="X-CarbonChain-Key-Challenge"),
    key_signature: str | None = Header(None, alias="X-CarbonChain-Key-Signature"),
    db: Session = Depends(get_db),
):
    _verify_regulator_key_proof(db, user, "regulator_account_create", key_challenge, key_signature)
    if not re.search(r"[A-Za-z]", req.password) or not re.search(r"\d", req.password):
        raise HTTPException(422, "正式监管账号密码须至少 8 位，且同时包含字母和数字")
    if db.query(User).filter(or_(User.username == req.operator_id, User.operator_id == req.operator_id)).first():
        raise HTTPException(409, "用户名已存在")
    account = User(
        username=req.operator_id, operator_id=req.operator_id, operator_name=req.operator_name,
        regulator_institution=req.institution, password_hash=hash_password(req.password), role="regulator",
        regulator_scope=req.regulator_scope, enterprise_name=req.operator_name,
        is_demo_account=False, approved=True, active=True,
    )
    db.add(account)
    db.flush()
    _add_audit(db, user.id, "regulator_account_create", str(account.id),
               f"创建监管账号: {account.username} ({account.regulator_scope})")
    db.commit()
    return api_response(data={"id": account.id, "username": account.username}, message="监管账号已创建")


@app.put("/api/regulator/accounts/{account_id}/status")
def update_regulator_account_status(
    account_id: int, req: RegulatorAccountStatusRequest,
    user: User = Depends(require_permission("regulator:manage")),
    key_challenge: str | None = Header(None, alias="X-CarbonChain-Key-Challenge"),
    key_signature: str | None = Header(None, alias="X-CarbonChain-Key-Signature"),
    db: Session = Depends(get_db),
):
    _verify_regulator_key_proof(db, user, "regulator_account_status", key_challenge, key_signature)
    account = db.get(User, account_id)
    if not account or account.role != "regulator":
        raise HTTPException(404, "监管账号不存在")
    if account.id == user.id and not req.active:
        raise HTTPException(409, "不能停用当前登录的超级管理员")
    if _regulator_scope(account) == "super_admin" and not req.active:
        active_admins = db.query(User).filter(
            User.role == "regulator", User.regulator_scope == "super_admin", User.active == True,
        ).count()
        if active_admins <= 1:
            raise HTTPException(409, "系统必须保留至少一个启用的超级管理员")
    account.active = req.active
    account.auth_version += 1
    _add_audit(db, user.id, "regulator_account_status", str(account.id),
               f"{account.username} -> {'active' if req.active else 'disabled'}")
    db.commit()
    return api_response(message="监管账号状态已更新")


@app.get("/api/auth/session")
def session_state(
    session_token: str = Cookie(None, alias=SESSION_COOKIE_NAME),
    db: Session = Depends(get_db),
):
    if not session_token:
        return api_response(data={"user": None})
    payload = decode_token(session_token)
    user = db.get(User, int(payload["sub"])) if payload else None
    if not user or not user.active or int(payload.get("ver", 0)) != user.auth_version:
        return api_response(data={"user": None})
    return api_response(data={"user": _session_user_payload(user)})


@app.get("/api/auth/me")
def me(user: User = Depends(get_current_user)):
    return api_response(data=_session_user_payload(user))


@app.post("/api/auth/mfa/setup")
def mfa_setup(user: User = Depends(get_current_user)):
    if user.mfa_enabled:
        raise HTTPException(409, "MFA 已启用")
    enrollment = generate_enrollment(user.username)
    return api_response(data={key: enrollment[key] for key in ("secret", "provisioning_uri", "qr_data_url")})


@app.post("/api/auth/mfa/confirm")
def mfa_confirm(
    req: MfaConfirmRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)
):
    encrypted = encrypt_secret(req.secret)
    if not verify_totp(encrypted, req.otp):
        raise HTTPException(400, "动态验证码无效")
    recovery_codes, recovery_hashes = generate_recovery_codes()
    user.mfa_secret_encrypted = encrypted
    user.mfa_recovery_hashes = recovery_hashes
    user.mfa_enabled = True
    user.auth_version += 1
    _add_audit(db, user.id, "mfa_enable", str(user.id), "TOTP MFA enabled")
    db.commit()
    return api_response(data={"recovery_codes": recovery_codes}, message="MFA 已启用，请保存恢复码并重新登录")


@app.post("/api/auth/mfa/disable")
def mfa_disable(
    req: MfaDisableRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)
):
    if not user.mfa_enabled or not verify_totp(user.mfa_secret_encrypted, req.otp):
        raise HTTPException(400, "动态验证码无效")
    user.mfa_enabled = False
    user.mfa_secret_encrypted = None
    user.mfa_recovery_hashes = None
    user.auth_version += 1
    _add_audit(db, user.id, "mfa_disable", str(user.id), "TOTP MFA disabled")
    db.commit()
    return api_response(message="MFA 已停用，当前会话已失效")



@app.get("/api/auth/security-keys")
def list_regulator_security_keys(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
):
    if user.role != "regulator":
        raise HTTPException(403, "仅监管账号可管理监管数字密钥")
    keys = db.query(RegulatorSecurityKey).filter(
        RegulatorSecurityKey.user_id == user.id
    ).order_by(desc(RegulatorSecurityKey.created_at)).all()
    return api_response(data=[{
        "id": key.id,
        "key_name": key.key_name,
        "key_type": key.key_type,
        "fingerprint": key.fingerprint,
        "active": key.active,
        "last_used_at": key.last_used_at.isoformat() if key.last_used_at else None,
        "created_at": key.created_at.isoformat() if key.created_at else None,
    } for key in keys])


@app.post("/api/auth/security-keys")
def bind_regulator_security_key(
    req: RegulatorSecurityKeyBindRequest,
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
):
    if user.role != "regulator":
        raise HTTPException(403, "仅监管账号可绑定监管数字密钥")
    canonical_jwk, _, fingerprint = _validate_p256_jwk(req.public_key_jwk)
    if db.query(RegulatorSecurityKey).filter(
        RegulatorSecurityKey.fingerprint == fingerprint
    ).first():
        raise HTTPException(409, "该监管数字密钥已绑定")
    key = RegulatorSecurityKey(
        id=str(uuid.uuid4()), user_id=user.id, key_name=req.key_name.strip(),
        key_type="simulated_ukey", public_key_jwk=canonical_jwk, fingerprint=fingerprint,
    )
    db.add(key)
    _add_audit(db, user.id, "regulator_key_bind", key.id,
               f"绑定软件模拟监管密钥: {fingerprint}")
    db.commit()
    return api_response(data={
        "id": key.id, "fingerprint": key.fingerprint, "key_name": key.key_name,
    }, message="监管数字密钥绑定成功")


@app.post("/api/auth/security-keys/operation-challenge")
def issue_regulator_security_challenge(
    req: RegulatorSecurityKeyChallengeRequest,
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
):
    if user.role != "regulator" or "regulator:manage" not in regulator_permissions(_regulator_scope(user)):
        raise HTTPException(403, "当前监管岗位无此操作权限")
    key = db.query(RegulatorSecurityKey).filter(
        RegulatorSecurityKey.user_id == user.id, RegulatorSecurityKey.active == True,
    ).order_by(RegulatorSecurityKey.created_at.desc()).first()
    if not key:
        raise HTTPException(409, "请先在安全设置中绑定监管数字密钥")
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    challenge = RegulatorSecurityChallenge(
        id=str(uuid.uuid4()), user_id=user.id, key_id=key.id, operation=req.operation,
        challenge=base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("="),
        expires_at=now + timedelta(seconds=REGULATOR_KEY_CHALLENGE_SECONDS),
    )
    db.add(challenge)
    db.commit()
    return api_response(data={
        "challenge_id": challenge.id,
        "challenge": challenge.challenge,
        "key_fingerprint": key.fingerprint,
        "expires_in": REGULATOR_KEY_CHALLENGE_SECONDS,
    })


@app.post("/api/enterprise/battery/upload")
def enterprise_upload(req: BatteryUploadRequest, user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db)):
    if not user.approved:
        raise HTTPException(403, "企业未通过审核，无法上传数据")
    if (user.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE) != "battery_manufacturer":
        raise HTTPException(403, "只有动力电池制造商可以创建电池护照")

    bid = _allocate_battery_passport_number(db, user.enterprise_id)
    raw_transport = req.transport or {}
    spec = {"type": req.battery_type, "capacity_kwh": req.capacity_kwh,
            "materials": {
                k: v for k, v in req.materials.items()
                if Decimal(str(v)) > Decimal("0")
            },
            "manufacturing": req.manufacturing,
            "transport": {
                "raw_distance_km": raw_transport.get("raw_distance_km", raw_transport.get("distance_km", 500)),
                "raw_weight_t": raw_transport.get("raw_weight_t", raw_transport.get("weight_t", req.capacity_kwh * Decimal("0.007"))),
                "fin_distance_km": 0,
                "fin_weight_t": 0,
            },
            "usage": {"total_charge_kwh": "0", "efficiency": "0.9", "lifetime_cycles": "0"},
            "recycling": {"recovery_rate": "0", "energy_kwh": "0"}}
    # The approved public-factor catalogue is part of the applicable-methodology
    # evidence package, including on newly initialised tenant databases.
    ensure_public_factor_catalog(db, calculator.FACTORS)
    db.flush()
    public_factors = db.query(EmissionFactor).filter(EmissionFactor.is_public == True).all()
    factor_overrides = {item.material: item.factor for item in public_factors}
    factor_snapshot = [{
        "material": item.material, "factor": item.factor, "unit": item.unit,
        "version": item.version, "source_title": item.source_title,
        "reference_year": item.reference_year, "geography": item.geography,
        "boundary": item.boundary, "citation": item.citation,
    } for item in public_factors if item.material in factor_overrides]
    # Material factors are part of the calculator's curated defaults even when
    # the public catalog only persists energy and transport rows on a fresh DB.
    # Preserve the exact calculator factor in the Evidence provenance snapshot.
    snapshotted_materials = {item["material"] for item in factor_snapshot}
    for material in spec["materials"]:
        if material in snapshotted_materials:
            continue
        factor = calculator.FACTORS.get(material)
        if not factor:
            raise HTTPException(422, f"缺少材料排放因子: {material}")
        factor_snapshot.append({
            "material": material, "factor": factor[0], "unit": factor[1],
            "version": "EF-PUBLIC-2026.1", "source_title": "CarbonChain curated calculator factors",
            "reference_year": "2026", "geography": "适用方法学默认值",
            "boundary": "原材料阶段", "citation": "CarbonChain curated calculator factors.",
        })
    result = calculator.calculate(spec, factor_overrides)
    result["factor_snapshot"] = factor_snapshot
    result["factor_catalog_version"] = "EF-PUBLIC-2026.1"
    result["methodology_version"] = METHODOLOGY_VERSION
    result["methodology_basis"] = METHODOLOGY_BASIS
    result["methodology_boundary"] = METHODOLOGY_BOUNDARY
    result["data_quality"] = "demonstration" if DEBUG or not IS_PRODUCTION else "declared"
    result["capacity_kwh"] = req.capacity_kwh  # 证书PDF需要，calculator不输出此字段
    result["evidence_reference"] = req.evidence_reference.strip()
    result["activity_data_complete"] = bool(
        spec["materials"]
        and Decimal(str(req.manufacturing.get("electricity_kwh", "0") or "0")) > 0
        and Decimal(str(spec["transport"]["raw_distance_km"] or "0")) > 0
        and Decimal(str(spec["transport"]["raw_weight_t"] or "0")) > 0
    )
    conformity = rule_conformity(result)
    result["rule_conformity"] = conformity
    json_result = _json_safe_decimal(result)

    stage_assignments = _default_stage_assignments(db)
    battery = Battery(battery_id=bid, passport_owner_enterprise_id=user.enterprise_id,
                      battery_type=req.battery_type, capacity_kwh=req.capacity_kwh,
                      weight_kg=spec.get("weight_kg", req.capacity_kwh*7),
                      total_carbon_kg=result["C_cradle_to_gate"], carbon_per_kwh=result["carbon_per_kWh"],
                      valid_years=req.valid_years,
                      data_quality="demonstration" if DEBUG or not IS_PRODUCTION else "declared",
                      source_type="enterprise_declaration", verification_level="offchain_reviewed",
                      stage_assignments=stage_assignments)
    factory = db.query(Factory).filter_by(enterprise_id=user.enterprise_id).first()
    line = db.query(ProductionLine).filter_by(enterprise_id=user.enterprise_id).first()
    material_enterprise_id = stage_assignments.get("material_supplier")
    supplier = db.query(Supplier).filter_by(enterprise_id=material_enterprise_id).first() if material_enterprise_id else None
    produced_at = datetime.now(timezone.utc)
    batch_id = create_production_batch_number(user.enterprise_id, produced_at)
    battery.batch_id = batch_id
    battery.factory_id = factory.factory_id if factory else None
    battery.production_line_id = line.line_id if line else None
    battery.production_date = produced_at
    battery.methodology_version = METHODOLOGY_VERSION
    db.add(battery)
    db.flush()
    if factory and line:
        db.add(ProductionBatch(
            batch_id=batch_id, enterprise_id=user.enterprise_id,
            factory_id=factory.factory_id, line_id=line.line_id,
            supplier_id=supplier.supplier_id if supplier else None,
            battery_id=bid, production_date=produced_at, quantity=1,
            process_parameters={"source": "enterprise-declaration", "simulation": True},
            quality_score=85,
        ))

    enterprise = db.query(Enterprise).filter(Enterprise.enterprise_id == user.enterprise_id).first()
    if not enterprise:
        enterprise = Enterprise(
            enterprise_id=user.enterprise_id,
            name=user.enterprise_name or user.enterprise_id,
            region=user.region or "华东地区",
            province=user.province or "江苏省", city=user.city or "常州市",
            district=user.district or "新北区", street=user.street or "示范产业园",
            province_code=user.province_code, city_code=user.city_code, district_code=user.district_code,
            stage=role_definition(user.supply_chain_role)["stage"],
            supply_chain_role=user.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE,
            verified=user.approved,
            data_quality=user.data_quality, source_type=user.source_type,
            verification_level=user.verification_level,
        )
        db.add(enterprise)

    chain_data = {
        "C_cradle_to_gate": json_result["C_cradle_to_gate"],
        "carbon_per_kWh": json_result["carbon_per_kWh"],
        "green_grade": json_result["green_grade"],
        "total_carbon_kg": json_result["C_cradle_to_gate"],
    }
    genesis_block = hash_chain.create_genesis_block(bid, chain_data, user.enterprise_id)
    db.add(CarbonBlock(**genesis_block, chain_valid=True))
    db.add(SupplyChainRecord(
        id=str(uuid.uuid4()), battery_id=bid, stage="MANUFACTURING", stage_order=20,
        enterprise_id=user.enterprise_id,
        organization_name=user.enterprise_name or user.enterprise_id,
        grade=result["green_grade"], compliant=conformity["is_conforming"],
        data_hash=genesis_block["data_hash"],
        private_data={"specification": _json_safe_decimal(spec), "calculation": json_result},
        status="approved", reviewed_at=datetime.now(timezone.utc),
    ))
    try:
        signed_creation = prepare_operation(
            db=db, operator_id=user.id, passport_id=bid, role="battery_manufacturer",
            event_type="passport.create", next_state="MANUFACTURED",
            operation_id=f"passport.create:{bid}",
            evidence={"data_hash": genesis_block["data_hash"],
                      "enterprise_id": user.enterprise_id,
                      "methodology_version": METHODOLOGY_VERSION},
        )
    except (RuntimeError, SigningServiceUnavailable) as exc:
        db.rollback()
        raise HTTPException(503, "组织签名服务暂不可用，护照未创建") from exc
    signed_creation.status = "submitted"
    db.add(signed_creation)

    # 自动创建证书申请（检查是否已被吊销）
    existing = db.query(CertificateRequest).filter(
        CertificateRequest.battery_id == bid, CertificateRequest.status == "revoked"
    ).first()
    if existing:
        raise HTTPException(403, "该电池证书已被吊销，不可重新申请")
    certificate_status = "pending" if conformity["is_conforming"] else "rejected"
    cert_req = CertificateRequest(
        user_id=user.id, enterprise_id=user.enterprise_id, battery_id=bid,
        battery_type=req.battery_type, battery_data=json_result, status=certificate_status,
        review_comment="" if conformity["is_conforming"] else rejection_comment(conformity),
        reviewed_at=None if conformity["is_conforming"] else datetime.now(timezone.utc),
    )
    db.add(cert_req)
    _add_audit(
        db, user.id, "certificate_rule_conformity", bid,
        f"{conformity['status']}; reasons={','.join(conformity['reasons']) or 'none'}",
    )
    _add_audit(db, user.id, "battery_upload", bid, f"上传电池数据: {req.battery_type} {req.capacity_kwh}kWh")
    db.commit()

    # The certificate workflow later requires a real, finalized Carbon
    # Evidence v2 source. Create it through the product Evidence services for
    # organization-backed runtimes; legacy tenant fixtures without an
    # organization registry remain unable to issue a certificate.
    if user.organization_id:
        try:
            carbon_package = CarbonEvidenceBuilder().build(
                db, user=user, battery_id=bid, specification=spec,
                calculation=result, operation_id=f"carbon.calculation:{bid}",
            )
            attest_package(db, carbon_package, router=_evidence_signer_router())
            cert_req.battery_data = {
                **(cert_req.battery_data or {}),
                "carbon_evidence_package_id": carbon_package.package_id,
            }
            db.commit()
        except Exception as exc:
            db.rollback()
            logger.exception("Carbon Evidence integration failed: battery=%s", bid)
            raise HTTPException(502, "电池已创建，但 Carbon Evidence 尚未完成") from exc

    return api_response(data={
        "battery_id": bid, "carbon_result": result,
        "certificate_status": certificate_status, "rule_conformity": conformity,
    }, message=("护照已进入证书监管队列，等待审核" if conformity["is_conforming"]
                 else "护照已进入证书监管队列，因规则不符合默认拒绝签发"))


@app.get("/api/regulator/public-factor-catalog")
def public_factor_catalog(
    category: str = Query("", max_length=32),
    user: User = Depends(require_permission("system:admin")),
    db: Session = Depends(get_db),
):
    factors = db.query(EmissionFactor).filter(EmissionFactor.is_public == True)
    if category:
        factors = factors.filter(EmissionFactor.category == category)
    rows = factors.order_by(EmissionFactor.category, EmissionFactor.material).all()
    return api_response(data=[{
        "id": row.id, "material": row.material, "factor": row.factor, "unit": row.unit,
        "category": row.category, "version": row.version, "source_title": row.source_title,
        "source_url": row.source_url, "geography": row.geography,
        "reference_year": row.reference_year, "boundary": row.boundary,
        "quality_level": row.quality_level, "license_note": row.license_note,
        "citation": row.citation, "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    } for row in rows])


@app.get("/api/enterprise/certificates")
def enterprise_certificates(user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db)):
    requests = db.query(CertificateRequest).filter(
        CertificateRequest.enterprise_id == user.enterprise_id
    ).order_by(desc(CertificateRequest.created_at)).all()

    return api_response(data=[{
        "id": r.id, "battery_id": r.battery_id, "battery_type": r.battery_type,
        "status": r.status, "review_comment": r.review_comment,
        "certificate_hash": r.certificate_hash,
        "issue_date": r.issue_date.isoformat() if r.issue_date else None,
        "expiry_date": r.expiry_date.isoformat() if r.expiry_date else None,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        "reviewed_at": r.reviewed_at.isoformat() if r.reviewed_at else None,
    } for r in requests])


@app.get("/api/enterprise/batteries")
def enterprise_batteries(user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db)):
    # 只显示本企业电池
    bats = _owned_batteries(db, user.enterprise_id).order_by(desc(Battery.created_at)).all()
    certs = {c.battery_id: {"id": c.id, "expiry": c.expiry_date} for c in db.query(CertificateRequest).filter(
        CertificateRequest.enterprise_id == user.enterprise_id, CertificateRequest.status == "approved"
    ).all()}
    return api_response(data=[{
        "battery_id": b.battery_id, "type": b.battery_type,
        "capacity_kwh": b.capacity_kwh, "total_carbon": round(b.total_carbon_kg, 2),
        "carbon_per_kwh": round(b.carbon_per_kwh, 2),
        "valid_years": b.valid_years or 10,
        "grade": _grade(b.carbon_per_kwh), "certificate_id": b.certificate_id,
        "cert_id": certs.get(b.battery_id, {}).get("id") if b.battery_id in certs else None,
        "expiry_date": certs.get(b.battery_id, {}).get("expiry").isoformat() if b.battery_id in certs and certs[b.battery_id]["expiry"] else None,
    } for b in bats])


@app.delete("/api/enterprise/battery/{battery_id}")
def enterprise_delete_battery(battery_id: str, user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db)):
    b = db.query(Battery).filter(Battery.battery_id == battery_id).first()
    if not b: raise HTTPException(404, "电池不存在")
    if _battery_owner_id(b) != user.enterprise_id:
        raise HTTPException(403, "无权删除其他企业的电池")
    protected_certificate = db.query(CertificateRequest).filter(
        CertificateRequest.battery_id == battery_id,
        CertificateRequest.status.in_(("approved", "revoked", "expired")),
    ).first()
    confirmed_anchor = None
    if protected_certificate or confirmed_anchor:
        raise HTTPException(409, "已签发或已完成链上确认的电池档案不可删除")
    db.query(SupplyChainRecord).filter(SupplyChainRecord.battery_id == battery_id).delete()
    db.query(CarbonBlock).filter(CarbonBlock.battery_id == battery_id).delete()
    db.query(CertificateRequest).filter(CertificateRequest.battery_id == battery_id).delete()
    db.delete(b)
    _add_audit(db, user.id, "battery_delete", battery_id, f"企业删除电池: {battery_id}")
    db.commit()
    return api_response(message="电池已删除")


@app.get("/api/batteries")
def list_batteries_public(user: User = Depends(require_role("regulator")), db: Session = Depends(get_db)):
    bats = db.query(Battery).order_by(desc(Battery.created_at)).all()
    return api_response(data=[_battery_governance_payload(b, db) for b in bats], meta={"total": len(bats)})



@app.get("/api/regulator/pending-enterprises")
def pending_enterprises(user: User = Depends(require_permission("enterprise:audit")), db: Session = Depends(get_db)):
    pending = db.query(User).filter(User.role == "enterprise", User.approved == False).all()
    return api_response(data=[{
        "id": u.id, "username": u.username, "enterprise_name": u.enterprise_name,
        "contact_email": u.contact_email,
                        "region": u.region, "province": u.province, "city": u.city,
                        "district": u.district,
        "supply_chain_role": u.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE,
        "supply_chain_role_label": role_definition(u.supply_chain_role)["label"],
        "created_at": u.created_at.isoformat() if u.created_at else None
    } for u in pending])


@app.post("/api/regulator/approve-enterprise/{user_id}")
def approve_enterprise(user_id: int, action: str = Query(..., pattern="^(approve|reject)$"),
                       user: User = Depends(require_permission("enterprise:audit")), db: Session = Depends(get_db)):
    ent = db.get(User, user_id)
    if not ent or ent.role != "enterprise":
        raise HTTPException(404, "企业不存在")

    if action == "approve":
        ent.approved = True
        participant = db.query(Enterprise).filter(Enterprise.enterprise_id == ent.enterprise_id).first()
        if not participant:
            definition = role_definition(ent.supply_chain_role)
            db.add(Enterprise(
                enterprise_id=ent.enterprise_id,
                name=ent.enterprise_name or ent.enterprise_id,
                region=ent.region or "华东地区",
                province=ent.province or "江苏省", city=ent.city or "常州市",
                district=ent.district or "新北区", street=ent.street or "示范产业园",
                stage=definition["stage"],
                supply_chain_role=ent.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE,
                organization_id=ent.organization_id,
                verified=True,
            ))
        _add_audit(db, user.id, "enterprise_approve", str(user_id), f"通过企业: {ent.enterprise_name}")
        db.commit()
        return api_response(message="企业已通过审核")
    else:
        # 拒绝：删除该企业用户记录
        _add_audit(db, user.id, "enterprise_reject", str(user_id), f"拒绝企业: {ent.enterprise_name}")
        db.delete(ent)
        db.commit()
        return api_response(message="企业注册已拒绝")

class BatteryEditRequest(BaseModel):
    battery_type: str = ""
    capacity_kwh: float = 0

class EnterpriseEditRequest(BaseModel):
    name: str = ""
    stage: str = ""
    supply_chain_role: str = Field("", pattern="^$|^(battery_manufacturer|material_supplier|logistics_provider|operating_enterprise|second_life_enterprise|recycler)$")


@app.get("/api/regulator/battery/{battery_id}")
def get_battery_detail(battery_id: str, user: User = Depends(require_role("regulator")), db: Session = Depends(get_db)):
    b = db.query(Battery).filter(Battery.battery_id == battery_id).first()
    if not b: raise HTTPException(404, "电池不存在")
    blocks = db.query(CarbonBlock).filter(CarbonBlock.battery_id == battery_id).order_by(CarbonBlock.stage_order).all()
    return api_response(data={
        "battery_id": b.battery_id, "type": b.battery_type, "capacity_kwh": b.capacity_kwh,
        "grade": _grade(b.carbon_per_kwh), "certificate_id": b.certificate_id,
        "created_at": b.created_at.isoformat() if b.created_at else None,
        "chain_blocks": [{"stage": blk.stage, "block_hash": blk.block_hash,
                          "integrity": "verified" if blk.chain_valid else "invalid"} for blk in blocks]
    })

@app.put("/api/regulator/battery/{battery_id}")
def update_battery(battery_id: str, req: BatteryEditRequest, user: User = Depends(require_permission("system:admin", require_mfa=True)), db: Session = Depends(get_db)):
    b = db.query(Battery).filter(Battery.battery_id == battery_id).first()
    if not b: raise HTTPException(404, "电池不存在")
    if req.battery_type: b.battery_type = req.battery_type
    if req.capacity_kwh: b.capacity_kwh = req.capacity_kwh
    _add_audit(db, user.id, "battery_edit", battery_id, f"修改电池: {battery_id}")
    db.commit()
    return api_response(message="电池数据已更新", data={"grade": _grade(b.carbon_per_kwh)})

@app.delete("/api/regulator/battery/{battery_id}")
def delete_battery(battery_id: str, user: User = Depends(require_permission("system:admin", require_mfa=True)), db: Session = Depends(get_db)):
    if IS_PRODUCTION:
        raise HTTPException(409, "生产环境不支持物理删除电池档案，请使用归档或证书吊销流程")
    b = db.query(Battery).filter(Battery.battery_id == battery_id).first()
    if not b: raise HTTPException(404, "电池不存在")
    db.query(CarbonBlock).filter(CarbonBlock.battery_id == battery_id).delete()
    db.query(SupplyChainRecord).filter(SupplyChainRecord.battery_id == battery_id).delete()
    db.query(CertificateRequest).filter(CertificateRequest.battery_id == battery_id).delete()
    db.delete(b)
    _add_audit(db, user.id, "battery_delete", battery_id, f"删除电池: {battery_id}")
    db.commit()
    return api_response(message="电池及关联数据已删除")


@app.get("/api/regulator/enterprises")
def list_all_enterprises(user: User = Depends(require_permission("system:admin")), db: Session = Depends(get_db)):
    users = db.query(User).filter(User.role == "enterprise").order_by(User.created_at.desc()).all()
    enterprises = db.query(Enterprise).all()
    ent_map = {e.enterprise_id: e for e in enterprises}
    # Passport numbers are deliberately opaque. Use the authoritative owner
    # relation instead of parsing the public identifier.
    owned_bat_per_ent = dict(
        db.query(Battery.passport_owner_enterprise_id, func.count(Battery.id))
        .filter(Battery.passport_owner_enterprise_id != None)
        .group_by(Battery.passport_owner_enterprise_id)
        .all()
    )
    assigned_bat_per_ent = {}
    for assignments, in db.query(Battery.stage_assignments).all():
        for role, enterprise_id in (assignments or {}).items():
            if role in ASSIGNABLE_ROLES and enterprise_id:
                assigned_bat_per_ent[enterprise_id] = assigned_bat_per_ent.get(enterprise_id, 0) + 1

    return api_response(data=[{
        "user_id": u.id, "username": u.username, "enterprise_name": u.enterprise_name,
        "contact_email": u.contact_email, "approved": u.approved, "active": u.active,
        "enterprise_id": u.enterprise_id,
        "supply_chain_role": u.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE,
        "supply_chain_role_label": role_definition(u.supply_chain_role)["label"],
        "stage": ent_map.get(u.enterprise_id, None).stage if u.enterprise_id in ent_map else "—",
        "battery_count": (
            owned_bat_per_ent.get(u.enterprise_id, 0)
            if (u.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE) == "battery_manufacturer"
            else assigned_bat_per_ent.get(u.enterprise_id, 0)
        ),
        "demo_password": DEMO_ENTERPRISE_PASSWORD if u.is_demo_account else None,
        "created_at": u.created_at.isoformat() if u.created_at else None,
    } for u in users])


@app.put("/api/regulator/enterprise/{enterprise_id}/status")
def update_enterprise_status(
    enterprise_id: str, req: EnterpriseStatusRequest,
    user: User = Depends(require_permission("system:admin")), db: Session = Depends(get_db),
):
    account = db.query(User).filter(
        User.enterprise_id == enterprise_id, User.role == "enterprise"
    ).first()
    if not account:
        raise HTTPException(404, "企业账号不存在")
    account.active = req.active
    account.auth_version += 1
    _add_audit(db, user.id, "enterprise_account_status", enterprise_id,
               f"{account.username} -> {'active' if req.active else 'disabled'}")
    db.commit()
    return api_response(message="企业账号状态已更新")

@app.put("/api/regulator/enterprise/{enterprise_id}")
def update_enterprise(enterprise_id: str, req: EnterpriseEditRequest,
                      user: User = Depends(require_permission("system:admin")), db: Session = Depends(get_db)):
    ent = db.query(Enterprise).filter(Enterprise.enterprise_id == enterprise_id).first()
    if not ent: raise HTTPException(404, "企业不存在")
    if req.name: ent.name = req.name
    if req.stage: ent.stage = req.stage
    if req.supply_chain_role:
        ent.supply_chain_role = req.supply_chain_role
        ent.stage = role_definition(req.supply_chain_role)["stage"]
        ent_user = db.query(User).filter(User.enterprise_id == enterprise_id, User.role == "enterprise").first()
        if ent_user:
            ent_user.supply_chain_role = req.supply_chain_role
            ent_user.auth_version += 1
    _add_audit(db, user.id, "enterprise_edit", enterprise_id, f"修改企业: {ent.name}")
    db.commit()
    return api_response(message="企业信息已更新")

@app.delete("/api/regulator/enterprise/{enterprise_id}")
def delete_enterprise(enterprise_id: str, user: User = Depends(require_permission("system:admin", require_mfa=True)), db: Session = Depends(get_db)):
    if IS_PRODUCTION:
        raise HTTPException(409, "生产环境不支持物理删除企业档案，请使用停用或归档流程")
    ent_user = db.query(User).filter(User.enterprise_id == enterprise_id, User.role == "enterprise").first()
    ent = db.query(Enterprise).filter(Enterprise.enterprise_id == enterprise_id).first()
    if not ent_user and not ent:
        raise HTTPException(404, "企业不存在")
    ent_name = ent.name if ent else (ent_user.enterprise_name if ent_user else enterprise_id)
    # 删关联数据
    db.query(CarbonBlock).filter(CarbonBlock.enterprise_id == enterprise_id).delete()
    bats = db.query(Battery).filter(Battery.passport_owner_enterprise_id == enterprise_id).all()
    for b in bats:
        db.query(CarbonBlock).filter(CarbonBlock.battery_id == b.battery_id).delete()
        db.query(SupplyChainRecord).filter(SupplyChainRecord.battery_id == b.battery_id).delete()
        db.query(CertificateRequest).filter(CertificateRequest.battery_id == b.battery_id).delete()
        db.query(ZkpProof).filter(ZkpProof.battery_id == b.battery_id).delete()
        db.delete(b)
    db.query(CertificateRequest).filter(CertificateRequest.enterprise_id == enterprise_id).delete()
    db.query(ZkpProof).filter(ZkpProof.enterprise_id == enterprise_id).delete()
    db.query(SupplyChainRecord).filter(SupplyChainRecord.enterprise_id == enterprise_id).delete()
    if ent_user:
        db.delete(ent_user)
    if ent:
        db.delete(ent)
    _add_audit(db, user.id, "enterprise_delete", enterprise_id, f"删除企业: {ent_name}")
    db.commit()
    return api_response(message="企业及全部关联数据已删除")


def _certificate_review_payloads(requests: list[CertificateRequest], db: Session) -> list[dict]:
    payloads = []
    for request in requests:
        payload = _certificate_governance_payload(request)
        enterprise = db.query(User).filter_by(
            role="enterprise", enterprise_id=request.enterprise_id
        ).first()
        payload["enterprise_name"] = enterprise.enterprise_name if enterprise else request.enterprise_id
        battery = db.query(Battery).filter_by(battery_id=request.battery_id).first()
        assigned_material = _assigned_enterprise_id(battery, "material_supplier") if battery else ""
        payload["upstream_ready"] = bool(assigned_material and db.query(SupplyChainRecord).filter_by(
            battery_id=request.battery_id, stage="MATERIAL_SUPPLY",
            enterprise_id=assigned_material, status="approved"
        ).first())
        payloads.append(payload)
    return payloads


@app.get("/api/regulator/pending-certificates")
def pending_certificates(user: User = Depends(require_permission("certificate:audit")), db: Session = Depends(get_db)):
    """Actionable certificate applications only; rejected records have a separate audit ledger."""
    requests = db.query(CertificateRequest).filter(
        CertificateRequest.status == "pending"
    ).order_by(desc(CertificateRequest.created_at)).all()
    return api_response(data=_certificate_review_payloads(requests, db))


@app.get("/api/regulator/rejected-certificates")
def rejected_certificates(user: User = Depends(require_permission("certificate:audit")), db: Session = Depends(get_db)):
    """Read-only regulator ledger for applications rejected by policy or rule conformity."""
    requests = db.query(CertificateRequest).filter(
        CertificateRequest.status == "rejected"
    ).order_by(desc(CertificateRequest.reviewed_at), desc(CertificateRequest.created_at)).all()
    return api_response(data=_certificate_review_payloads(requests, db))
    return api_response(data=payloads)


@app.post("/api/regulator/audit-certificate")
def audit_certificate(req: AuditRequest, user: User = Depends(require_permission("certificate:audit")), db: Session = Depends(get_db)):
    cr = db.get(CertificateRequest, req.request_id)
    if not cr:
        raise HTTPException(404, "申请不存在")
    if cr.status != "pending":
        return api_response(success=False, error="该申请已被处理")

    if req.action == "approve":
        conformity = rule_conformity(cr.battery_data)
        if not conformity["is_conforming"]:
            cr.status = "rejected"
            cr.reviewer_id = user.id
            cr.review_comment = rejection_comment(conformity)
            cr.reviewed_at = datetime.now(timezone.utc)
            _add_audit(db, user.id, "certificate_rule_rejected", str(cr.id),
                       f"{cr.battery_id}: {','.join(conformity['reasons'])}")
            db.commit()
            return api_response(
                success=False,
                data={"status": cr.status, "rule_conformity": conformity},
                error="核算规则不符合，系统已拒绝签发证书",
            )
        manufacturing_record = db.query(SupplyChainRecord).filter_by(
            battery_id=cr.battery_id, stage="MANUFACTURING"
        ).first()
        bat = db.query(Battery).filter(Battery.battery_id == cr.battery_id).first()
        assigned_material = _assigned_enterprise_id(bat, "material_supplier") if bat else ""
        if manufacturing_record and (not assigned_material or not db.query(SupplyChainRecord).filter_by(
            battery_id=cr.battery_id, stage="MATERIAL_SUPPLY",
            enterprise_id=assigned_material, status="approved"
        ).first()):
            raise HTTPException(409, "上游材料声明尚未审核完成，不能签发证书")
        try:
            data = cr.battery_data or {}
            valid_years = bat.valid_years if bat and bat.valid_years else 10
            issue_dt = datetime.now(timezone.utc)
            from datetime import timedelta
            expiry_dt = issue_dt + timedelta(days=valid_years * 365)
            # A certificate activates the immutable registration key as the
            # single public passport/certificate number. No second code exists.
            serial = cr.certificate_serial or cr.battery_id
            verification_url = (
                f"{PUBLIC_BASE_URL.rstrip('/')}/login.html#/verify/{quote(serial, safe='')}"
            )
            path = generate_certificate(
                battery_id=cr.battery_id, battery_type=cr.battery_type,
                total_carbon=data.get("C_cradle_to_gate", data.get("C_total", 0)),
                carbon_per_kwh=data.get("carbon_per_kWh", 0),
                green_grade=data.get("green_grade", "B"), green_label=data.get("green_label", "低碳合格"),
                capacity_kwh=data.get("capacity_kwh", 0),
                valid_years=valid_years, issue_date=issue_dt, expiry_date=expiry_dt,
                certificate_serial=serial, verification_code=verification_url,
                manufacturer_name=(db.query(User.enterprise_name).filter(
                    User.role == "enterprise", User.enterprise_id == cr.enterprise_id
                ).scalar() or cr.enterprise_id),
            )
            cr.certificate_path = path
            cr.certificate_template_key, cr.certificate_template_version = _enterprise_certificate_template(
                db, cr.enterprise_id
            )
            cr.certificate_hash = hashlib.sha256(open(path, "rb").read()).hexdigest()
            cr.certificate_serial = serial
            version, signed_operation, chain_payload = prepare_signed_certificate_version(
                db=db, request=cr, battery=bat, pdf_path=path, issue_at=issue_dt,
                valid_until=expiry_dt, template_key=cr.certificate_template_key,
                template_version=cr.certificate_template_version, operator_id=user.id,
            )
            db.add(signed_operation)
            db.add(version)
            cr.signature_version = version.protocol
            cr.issue_date = issue_dt
            cr.expiry_date = expiry_dt
            if bat:
                bat.certificate_id = serial
        except Exception as e:
            db.rollback()
            logger.exception("证书生成失败，审核未提交: id=%s", req.request_id)
            raise HTTPException(500, "证书生成失败，审核未提交") from e

    cr.status = "pending_chain" if req.action == "approve" else "rejected"
    cr.reviewer_id = user.id
    cr.review_comment = req.comment
    cr.reviewed_at = datetime.now(timezone.utc)
    logger.info("证书审核: id=%s action=%s status=%s", req.request_id, req.action, cr.status)

    _add_audit(db, user.id, f"certificate_{req.action}", str(req.request_id),
               f"证书审核: {cr.battery_id} -> {cr.status}")
    db.commit()

    # Certificate business issuance and Certificate Evidence anchoring are
    # separate states.  The projection uses the already-issued immutable
    # certificate and closes through the normal signer/V4 path; retries reuse
    # the deterministic projection operation identity.
    if req.action == "approve" and cr.status == "pending_chain":
        try:
            integrate_issued_certificate(
                db, request=cr, issuer_user=user,
                router=_evidence_signer_router(),
            )
        except Exception:
            db.rollback()
            logger.exception("Certificate Evidence integration failed: id=%s", req.request_id)
            raise HTTPException(502, "证书已签发，但 Certificate Evidence 尚未完成")

    return api_response(data={"status": cr.status, "certificate_hash": cr.certificate_hash},
                        message="证书已签署，等待联盟链确认" if req.action == "approve" else "证书已拒绝")

@app.post("/api/regulator/revoke-certificate/{request_id}")
def revoke_certificate(request_id: int, user: User = Depends(require_permission("certificate:audit")), db: Session = Depends(get_db)):
    cr = db.get(CertificateRequest, request_id)
    if not cr: raise HTTPException(404, "证书不存在")
    if cr.status != "approved":
        raise HTTPException(409, "仅已签发证书可以吊销")
    if cr.status == "revoked":
        return api_response(success=False, error="证书已被吊销")
    version = db.query(CertificateVersion).filter_by(
        request_id=request_id, status="active"
    ).order_by(desc(CertificateVersion.revision)).first()
    if not version:
        raise HTTPException(409, "证书缺少已确认的非对称签名版本")
    try:
        operation, reason_digest = prepare_certificate_status(
            db=db, operator_id=user.id, passport_id=cr.battery_id,
            certificate_version_id=version.certificate_version_id,
            status="revoked", reason="监管机构吊销",
        )
    except (RuntimeError, SigningServiceUnavailable) as exc:
        db.rollback()
        raise HTTPException(503, "组织签名服务暂不可用，吊销未提交") from exc
    db.add(operation)
    cr.status = "pending_revoke_chain"
    cr.reviewer_id = user.id
    cr.review_comment = "证书已吊销"
    cr.reviewed_at = datetime.now(timezone.utc)
    _add_audit(db, user.id, "certificate_revoke_submitted", str(request_id),
               f"吊销签名已提交: {cr.battery_id}; reason_digest={reason_digest}")
    db.commit()
    return api_response(data={"status": cr.status}, message="吊销签名已提交，等待联盟链确认")

# 上传时检查是否存在已吊销证书
def _can_apply_cert(battery_id: str, db) -> bool:
    return not db.query(CertificateRequest).filter(
        CertificateRequest.battery_id == battery_id, CertificateRequest.status == "revoked"
    ).first()


@app.get("/api/regulator/all-certificates")
def all_certificates(user: User = Depends(require_permission("certificate:audit")), db: Session = Depends(get_db)):
    requests = db.query(CertificateRequest).order_by(desc(CertificateRequest.created_at)).all()
    return api_response(data=[_certificate_governance_payload(r) for r in requests])



@app.get("/api/certificate/download/{request_id}")
def certificate_download(request_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    cr = db.get(CertificateRequest, request_id)
    if not cr or not cr.certificate_path:
        raise HTTPException(404, "证书不存在")
    if user.role == "enterprise" and cr.enterprise_id != user.enterprise_id:
        raise HTTPException(403, "无权下载")
    if not os.path.exists(cr.certificate_path):
        raise HTTPException(404, "证书文件丢失")
    actual_hash = hashlib.sha256(Path(cr.certificate_path).read_bytes()).hexdigest()
    if not cr.certificate_hash or not secrets.compare_digest(actual_hash, cr.certificate_hash):
        logger.error("证书文件完整性校验失败: id=%s battery=%s", cr.id, cr.battery_id)
        raise HTTPException(409, "证书文件完整性校验失败，已阻止下载")
    return FileResponse(cr.certificate_path, media_type="application/pdf", filename=f"{cr.battery_id}.pdf")


@app.get("/api/certificate/view/{request_id}")
def certificate_view(request_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Render the issued, integrity-checked certificate inline in the browser."""
    cr = db.get(CertificateRequest, request_id)
    if not cr or cr.status != "approved" or not cr.certificate_path:
        raise HTTPException(404, "未找到已签发证书")
    if user.role == "enterprise" and cr.enterprise_id != user.enterprise_id:
        raise HTTPException(403, "无权查看该证书")
    if not os.path.isfile(cr.certificate_path):
        raise HTTPException(404, "证书文件缺失")
    actual_hash = hashlib.sha256(Path(cr.certificate_path).read_bytes()).hexdigest()
    if not cr.certificate_hash or not secrets.compare_digest(actual_hash, cr.certificate_hash):
        logger.error("证书文件完整性校验失败: id=%s battery=%s", cr.id, cr.battery_id)
        raise HTTPException(409, "证书文件完整性校验失败，已阻止查看")
    return FileResponse(
        cr.certificate_path,
        media_type="application/pdf",
        filename=f"{cr.certificate_serial or cr.battery_id}.pdf",
        content_disposition_type="inline",
    )


@app.get("/api/certificate/label/{request_id}")
def certificate_label_download(request_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Download the fixed-size physical passport label for an issued certificate."""
    cr = db.get(CertificateRequest, request_id)
    if not cr or cr.status != "approved" or not cr.certificate_serial:
        raise HTTPException(404, "未找到已签发证书")
    if user.role == "enterprise" and cr.enterprise_id != user.enterprise_id:
        raise HTTPException(403, "无权下载")
    version = db.query(CertificateVersion).filter_by(
        request_id=cr.id, status="issued"
    ).order_by(desc(CertificateVersion.revision)).first()
    operation = db.get(SignedBusinessOperation, version.chain_operation_id) if version else None
    key = db.query(OrganizationSigningKey).filter_by(
        organization_id=version.issuer_organization_id, key_id=version.issuer_key_id
    ).first() if version else None
    if not version or not operation or not key or not BUSINESS_SIGNING_CONTRACT_ADDRESS:
        raise HTTPException(409, "证书登记签名无效，已阻止标签生成")
    try:
        typed = certificate_typed_data(chain_id=BUSINESS_SIGNING_CHAIN_ID,
                                       contract_address=BUSINESS_SIGNING_CONTRACT_ADDRESS,
                                       payload=operation.payload_json)
        if recover_typed_data(typed, version.signature).lower() != key.address.lower():
            raise ValueError("signer mismatch")
    except (ValueError, TypeError):
        raise HTTPException(409, "证书登记签名无效，已阻止标签生成")
    label_path = generate_certificate_label(
        cr.certificate_serial, cr.battery_id, cr.battery_type,
        cr.issue_date, cr.expiry_date,
        (db.query(User.enterprise_name).filter(
            User.role == "enterprise", User.enterprise_id == cr.enterprise_id
        ).scalar() or cr.enterprise_id),
        f"{PUBLIC_BASE_URL.rstrip('/')}/login.html#/verify/{quote(cr.certificate_serial, safe='')}",
        output_dir=CERTIFICATE_DIR,
    )
    return FileResponse(label_path, media_type="application/pdf", filename=f"{cr.certificate_serial}-label.pdf")



def _enterprise_id_from_battery_id(battery_id: str) -> str:
    parts = (battery_id or "").split("_")
    return f"{parts[1]}_{parts[2]}" if len(parts) >= 3 else ""


def _battery_owner_id(battery: Battery) -> str:
    return battery.passport_owner_enterprise_id or _enterprise_id_from_battery_id(battery.battery_id)


ASSIGNABLE_ROLES = tuple(
    role for role in SUPPLY_CHAIN_ROLES if role != "battery_manufacturer"
)


def _default_stage_assignments(db: Session) -> dict[str, str]:
    assignments = {}
    for role in ASSIGNABLE_ROLES:
        partner = db.query(User).filter_by(
            role="enterprise", supply_chain_role=role, approved=True
        ).order_by(User.id).first()
        if partner:
            assignments[role] = partner.enterprise_id
    return assignments


def ensure_stage_assignments(db: Session) -> None:
    defaults = _default_stage_assignments(db)
    changed = False
    for battery in db.query(Battery).all():
        assignments = dict(battery.stage_assignments or {})
        for role in ASSIGNABLE_ROLES:
            if assignments.get(role):
                continue
            definition = role_definition(role)
            record = db.query(SupplyChainRecord).filter_by(
                battery_id=battery.battery_id,
                stage=definition["stage"],
            ).order_by(desc(SupplyChainRecord.created_at)).first()
            enterprise_id = record.enterprise_id if record else defaults.get(role)
            if enterprise_id:
                assignments[role] = enterprise_id
                changed = True
        battery.stage_assignments = assignments
    if changed:
        db.commit()


def _assigned_enterprise_id(battery: Battery, role: str) -> str:
    return str((battery.stage_assignments or {}).get(role) or "")


def _stage_assignments_payload(db: Session, battery: Battery) -> dict:
    result = {}
    for role, enterprise_id in (battery.stage_assignments or {}).items():
        if role not in ASSIGNABLE_ROLES or not enterprise_id:
            continue
        partner = db.query(User).filter_by(
            role="enterprise", enterprise_id=enterprise_id
        ).first()
        result[role] = {
            "enterprise_id": enterprise_id,
            "enterprise_name": partner.enterprise_name if partner else enterprise_id,
            "role_label": role_definition(role)["label"],
            "stage_label": role_definition(role)["stage_label"],
        }
    return result


def _owned_batteries(db: Session, enterprise_id: str):
    return db.query(Battery).filter(or_(
        Battery.passport_owner_enterprise_id == enterprise_id,
        and_(
            Battery.passport_owner_enterprise_id == None,
            Battery.battery_id.contains(f"_{enterprise_id}_"),
        ),
    ))


def _assigned_battery_ids(db: Session, role: str, enterprise_id: str) -> list[str]:
    return [
        battery.battery_id for battery in db.query(Battery).all()
        if _assigned_enterprise_id(battery, role) == enterprise_id
    ]


def _user_participates_in_battery(user: User, battery: Battery) -> bool:
    role = user.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE
    if role == "battery_manufacturer":
        return _battery_owner_id(battery) == user.enterprise_id
    return _assigned_enterprise_id(battery, role) == user.enterprise_id


def _role_stage_order(user: User) -> int:
    return int(role_definition(user.supply_chain_role)["stage_order"])


def _enterprise_visible_stage_filter(user: User):
    """Expose upstream stages plus the viewer's own record at the current stage."""
    stage_order = _role_stage_order(user)
    return or_(
        SupplyChainRecord.stage_order < stage_order,
        and_(
            SupplyChainRecord.stage_order == stage_order,
            SupplyChainRecord.enterprise_id == user.enterprise_id,
        ),
    )


def _previous_required_stage(role: str) -> str | None:
    return {
        "logistics_provider": "MANUFACTURING",
        "operating_enterprise": "LOGISTICS",
        "second_life_enterprise": "OPERATION",
        "recycler": "SECOND_LIFE",
    }.get(role)


def _previous_required_role(role: str) -> str | None:
    return {
        "logistics_provider": "battery_manufacturer",
        "operating_enterprise": "logistics_provider",
        "second_life_enterprise": "operating_enterprise",
        "recycler": "second_life_enterprise",
    }.get(role)


def _downstream_submission_ready(db: Session, battery: Battery, role: str) -> tuple[bool, str]:
    certificate = _latest_certificate(db, battery.battery_id)
    if not certificate or certificate.status != "approved":
        return False, "证书尚未由监管签发"
    if not certificate.label_activated_at:
        return False, "制造商尚未确认二维码标识安装并激活流转"
    required_stage = _previous_required_stage(role)
    required_role = _previous_required_role(role)
    required_enterprise = (
        _battery_owner_id(battery)
        if required_role == "battery_manufacturer"
        else _assigned_enterprise_id(battery, required_role or "")
    )
    if required_stage and (not required_enterprise or not db.query(SupplyChainRecord).filter_by(
        battery_id=battery.battery_id, stage=required_stage,
        enterprise_id=required_enterprise, status="approved"
    ).first()):
        return False, "上一生命周期阶段尚未审核完成"
    return True, ""


def _battery_payload(battery: Battery) -> dict:
    return {
        "battery_id": battery.battery_id,
        "battery_identifier_kind": identifier_kind(battery.battery_id),
        "passport_owner_enterprise_id": _battery_owner_id(battery),
        "type": battery.battery_type,
        "capacity_kwh": battery.capacity_kwh,
        "total_carbon_kg": round(battery.total_carbon_kg or 0, 2),
        "carbon_per_kwh": round(battery.carbon_per_kwh or 0, 2),
        "grade": _grade(battery.carbon_per_kwh or 0),
        "enterprise_id": _battery_owner_id(battery),
        "certificate_id": battery.certificate_id,
        "valid_years": battery.valid_years,
        "created_at": battery.created_at.isoformat() if battery.created_at else None,
    }


def _battery_rule_conformity(db: Session, battery: Battery) -> dict:
    certificate = _latest_certificate(db, battery.battery_id)
    if not certificate:
        return rule_conformity({})
    return (certificate.battery_data or {}).get("rule_conformity") or rule_conformity(
        certificate.battery_data
    )


def _battery_governance_payload(battery: Battery, db: Session) -> dict:
    """Non-sensitive battery projection for regulators, peers, and public flows."""
    return {
        "battery_id": battery.battery_id,
        "passport_owner_enterprise_id": _battery_owner_id(battery),
        "enterprise_id": _battery_owner_id(battery),
        "type": battery.battery_type,
        "capacity_kwh": battery.capacity_kwh,
        "grade": _grade(battery.carbon_per_kwh or 0),
        "compliance": "compliant" if _battery_rule_conformity(db, battery)["is_conforming"] else "non_compliant",
        "certificate_id": battery.certificate_id,
        "created_at": battery.created_at.isoformat() if battery.created_at else None,
    }


def _stage_record_payload(record: SupplyChainRecord, viewer: User | None = None) -> dict:
    definition = next(
        (item for item in SUPPLY_CHAIN_ROLES.values() if item["stage"] == record.stage),
        {"stage_label": record.stage},
    )
    payload = {
        "id": record.id,
        "battery_id": record.battery_id,
        "stage": record.stage,
        "stage_label": definition["stage_label"],
        "stage_order": record.stage_order,
        "enterprise_id": record.enterprise_id,
        "organization_name": record.organization_name,
        "grade": record.grade,
        "compliance": "compliant" if record.compliant else "non_compliant",
        "data_hash": record.data_hash,
        "status": record.status,
        "created_at": record.created_at.isoformat() if record.created_at else None,
        "reviewed_at": record.reviewed_at.isoformat() if record.reviewed_at else None,
    }
    if viewer and viewer.role == "enterprise" and viewer.enterprise_id == record.enterprise_id:
        payload["private_data"] = record.private_data
    return payload


def sync_demo_location_defaults(db: Session) -> None:
    """Backfill only legacy demo records that still have the old broad region."""
    locations = {
        "battery_manufacturer": [("江苏省", "常州市", "新北区"), ("安徽省", "合肥市", "包河区"), ("四川省", "宜宾市", "翠屏区")],
        "material_supplier": [("江西省", "赣州市", "章贡区"), ("湖南省", "长沙市", "岳麓区"), ("广东省", "惠州市", "惠城区")],
        "logistics_provider": [("上海市", "上海市", "浦东新区"), ("浙江省", "宁波市", "北仑区"), ("广东省", "广州市", "南沙区")],
        "operating_enterprise": [("北京市", "北京市", "朝阳区"), ("湖北省", "武汉市", "江汉区"), ("重庆市", "重庆市", "渝北区")],
        "second_life_enterprise": [("江苏省", "南京市", "江宁区"), ("山东省", "青岛市", "黄岛区"), ("福建省", "厦门市", "同安区")],
        "recycler": [("浙江省", "衢州市", "衢江区"), ("河南省", "洛阳市", "孟津区"), ("广东省", "韶关市", "曲江区")],
    }
    role_indexes: dict[str, int] = {}
    for account in db.query(User).filter(User.role == "enterprise", User.region == "华东地区").order_by(User.id):
        role = account.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE
        if role not in locations:
            continue
        province, city, district = locations[role][role_indexes.get(role, 0) % len(locations[role])]
        role_indexes[role] = role_indexes.get(role, 0) + 1
        account.region = district
        account.province, account.city, account.district = province, city, district
        region = resolve_region_names(province, city, district)
        if region:
            account.province_code = region["province_code"]
            account.city_code = region["city_code"]
            account.district_code = region["district_code"]
        participant = db.query(Enterprise).filter(Enterprise.enterprise_id == account.enterprise_id).first()
        if participant:
            participant.region = district
            participant.province, participant.city, participant.district = province, city, district
            if region:
                participant.province_code = region["province_code"]
                participant.city_code = region["city_code"]
                participant.district_code = region["district_code"]


def ensure_v3_demo_context(db: Session, local_demo_credentials: bool = True) -> None:
    """Idempotent local fixtures covering the complete product-centric collaboration flow."""
    demo_companies = [
        ("material_partner", "material123", "ENT_MAT_001", "华源正极材料有限公司", "material_supplier"),
        ("material_partner2", "material123", "ENT_MAT_002", "新岭锂资源有限公司", "material_supplier"),
        ("logistics_partner", "logistics123", "ENT_LOG_001", "迅达绿色物流有限公司", "logistics_provider"),
        ("operator_partner", "operator123", "ENT_OPS_001", "城际新能源运营有限公司", "operating_enterprise"),
        ("secondlife_partner", "secondlife123", "ENT_SEC_001", "启新梯次利用有限公司", "second_life_enterprise"),
        ("recycler_partner", "recycler123", "ENT_REC_001", "循环再生科技有限公司", "recycler"),
    ]
    demo_regions = {
        "material_supplier": ["江西赣州", "湖南长沙"],
        "logistics_provider": ["上海"],
        "operating_enterprise": ["北京"],
        "second_life_enterprise": ["江苏南京"],
        "recycler": ["浙江衢州"],
    }
    for index, (username, password, enterprise_id, name, role) in enumerate(demo_companies):
        region = demo_regions[role][index % len(demo_regions[role])]
        user = db.query(User).filter(User.username == username).first()
        if not user:
            login_password = password if local_demo_credentials else secrets.token_urlsafe(32)
            db.add(User(
                username=username, password_hash=hash_password(login_password), role="enterprise",
                enterprise_id=enterprise_id, enterprise_name=name,
                contact_email=f"{username}@carbonchain.demo",
                supply_chain_role=role, region=region, approved=True,
            ))
        else:
            user.region = user.region or region
        participant = db.query(Enterprise).filter(Enterprise.enterprise_id == enterprise_id).first()
        if not participant:
            definition = role_definition(role)
            db.add(Enterprise(
                enterprise_id=enterprise_id, name=name, region=region, stage=definition["stage"],
                supply_chain_role=role, verified=True,
            ))
        elif not participant.region:
            participant.region = region
    for user in db.query(User).filter(User.role == "enterprise").all():
        user.supply_chain_role = user.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE
    fallback_locations = {
        "battery_manufacturer": [("江苏省", "常州市", "新北区"), ("安徽省", "合肥市", "包河区"), ("四川省", "宜宾市", "翠屏区")],
        "material_supplier": [("江西省", "赣州市", "章贡区"), ("湖南省", "长沙市", "岳麓区"), ("广东省", "惠州市", "惠城区")],
        "logistics_provider": [("上海市", "上海市", "浦东新区"), ("浙江省", "宁波市", "北仑区"), ("广东省", "广州市", "南沙区")],
        "operating_enterprise": [("北京市", "北京市", "朝阳区"), ("湖北省", "武汉市", "江汉区"), ("重庆市", "重庆市", "渝北区")],
        "second_life_enterprise": [("江苏省", "南京市", "江宁区"), ("山东省", "青岛市", "黄岛区"), ("福建省", "厦门市", "同安区")],
        "recycler": [("浙江省", "衢州市", "衢江区"), ("河南省", "洛阳市", "孟津区"), ("广东省", "韶关市", "曲江区")],
    }
    role_indexes: dict[str, int] = {}
    for user in db.query(User).filter(User.role == "enterprise").order_by(User.id).all():
        role = user.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE
        if role in fallback_locations and user.region != user.district:
            location = fallback_locations[role][role_indexes.get(role, 0) % len(fallback_locations[role])]
            role_indexes[role] = role_indexes.get(role, 0) + 1
            user.region = location[2]
            user.province, user.city, user.district = location
            region = resolve_region_names(*location)
            if region:
                user.province_code = region["province_code"]
                user.city_code = region["city_code"]
                user.district_code = region["district_code"]
    for enterprise in db.query(Enterprise).all():
        enterprise.supply_chain_role = enterprise.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE
        owner = db.query(User).filter(User.enterprise_id == enterprise.enterprise_id, User.role == "enterprise").first()
        if owner:
            enterprise.region = owner.region
            enterprise.province = owner.province
            enterprise.city = owner.city
            enterprise.district = owner.district
            enterprise.street = owner.street
    db.flush()

    batteries = db.query(Battery).order_by(Battery.id).all()
    for battery in batteries:
        if not battery.passport_owner_enterprise_id:
            battery.passport_owner_enterprise_id = _enterprise_id_from_battery_id(battery.battery_id)
    for certificate in db.query(CertificateRequest).filter(
        CertificateRequest.status == "approved",
        CertificateRequest.label_activated_at == None,
    ).all():
        certificate.label_activated_at = certificate.issue_date or certificate.reviewed_at or certificate.created_at
    # Keep lifecycle compliance tied to declaration evidence, never to the
    # comparative carbon-performance band stored in ``grade``.
    for record in db.query(SupplyChainRecord).all():
        if isinstance(record.private_data, dict):
            record.compliant = stage_rule_conformity(record.private_data)
    for index, battery in enumerate(batteries[:10], start=1):
        owner_id = _battery_owner_id(battery)
        owner = db.query(User).filter(User.enterprise_id == owner_id, User.role == "enterprise").first()
        if owner and not db.query(SupplyChainRecord).filter_by(
            battery_id=battery.battery_id, stage="MANUFACTURING", enterprise_id=owner_id
        ).first():
            private = {
                "declared_carbon_kg": battery.total_carbon_kg,
                "normalized_intensity": battery.carbon_per_kwh,
                "activity_data": {"source": "historical-manufacturing-record"},
            }
            digest = hashlib.sha256(json.dumps(private, sort_keys=True).encode()).hexdigest()
            db.add(SupplyChainRecord(
                id=str(uuid.uuid4()), battery_id=battery.battery_id,
                stage="MANUFACTURING", stage_order=20, enterprise_id=owner_id,
                organization_name=owner.enterprise_name or owner_id,
                grade=_grade(battery.carbon_per_kwh or 0),
                compliant=stage_rule_conformity(private),
                data_hash=digest, private_data=private, status="approved",
                reviewed_at=datetime.now(timezone.utc),
            ))
        for _, _, enterprise_id, name, role in demo_companies:
            definition = role_definition(role)
            if db.query(SupplyChainRecord).filter_by(
                battery_id=battery.battery_id,
                stage=definition["stage"], enterprise_id=enterprise_id,
            ).first():
                continue
            declared = round((18 + definition["stage_order"] * 0.55) * (1 + index / 100), 2)
            normalized = declared / max(battery.capacity_kwh or 1, 1)
            grade = _grade(normalized)
            private = {
                "declared_carbon_kg": declared,
                "normalized_intensity": round(normalized, 4),
                "activity_data": {"batch_sequence": index, "role": role},
                "evidence_reference": f"DEMO-{enterprise_id}-{index:03d}",
            }
            digest = hashlib.sha256(json.dumps(private, sort_keys=True).encode()).hexdigest()
            db.add(SupplyChainRecord(
                id=str(uuid.uuid4()), battery_id=battery.battery_id,
                stage=definition["stage"], stage_order=definition["stage_order"],
                enterprise_id=enterprise_id, organization_name=name,
                grade=grade, compliant=stage_rule_conformity(private),
                data_hash=digest, private_data=private, status="approved",
                reviewed_at=datetime.now(timezone.utc),
            ))
    db.commit()


def _certificate_payload(record: CertificateRequest) -> dict:
    data = record.battery_data or {}
    conformity = data.get("rule_conformity") or rule_conformity(data)
    return {
        "id": record.id,
        "enterprise_id": record.enterprise_id,
        "battery_id": record.battery_id,
        "battery_type": record.battery_type,
        "status": record.status,
        "green_grade": data.get("green_grade"),
        "green_label": data.get("green_label"),
        "rule_conformity": conformity,
        "carbon_per_kwh": data.get("carbon_per_kWh"),
        "total_carbon_kg": data.get("C_cradle_to_gate", data.get("C_total")),
        "review_comment": record.review_comment,
        "certificate_hash": record.certificate_hash,
        "certificate_serial": record.certificate_serial,
        "signature_version": record.signature_version,
        "created_at": record.created_at.isoformat() if record.created_at else None,
        "reviewed_at": record.reviewed_at.isoformat() if record.reviewed_at else None,
        "issue_date": record.issue_date.isoformat() if record.issue_date else None,
        "expiry_date": record.expiry_date.isoformat() if record.expiry_date else None,
        "label_activated_at": record.label_activated_at.isoformat() if record.label_activated_at else None,
    }


def _certificate_governance_payload(record: CertificateRequest) -> dict:
    data = record.battery_data or {}
    grade = data.get("green_grade") or "N/A"
    conformity = data.get("rule_conformity") or rule_conformity(data)
    return {
        "id": record.id,
        "enterprise_id": record.enterprise_id,
        "battery_id": record.battery_id,
        "battery_type": record.battery_type,
        "status": record.status,
        "green_grade": grade,
        "compliance": "compliant" if conformity["is_conforming"] else "non_compliant",
        "rule_conformity": conformity,
        "compliance_reasons": conformity["reasons"],
        "methodology_version": data.get("methodology_version", "CCF-2026.1"),
        "certificate_hash": record.certificate_hash,
        "certificate_serial": record.certificate_serial,
        "signature_version": record.signature_version,
        "review_comment": record.review_comment,
        "created_at": record.created_at.isoformat() if record.created_at else None,
        "reviewed_at": record.reviewed_at.isoformat() if record.reviewed_at else None,
        "issue_date": record.issue_date.isoformat() if record.issue_date else None,
        "expiry_date": record.expiry_date.isoformat() if record.expiry_date else None,
        "label_activated_at": record.label_activated_at.isoformat() if record.label_activated_at else None,
    }


def _latest_certificate(db: Session, battery_id: str) -> CertificateRequest | None:
    return db.query(CertificateRequest).filter(
        CertificateRequest.battery_id == battery_id
    ).order_by(desc(CertificateRequest.created_at)).first()


def _passport_workflow_payload(db: Session, battery: Battery) -> dict:
    certificate = _latest_certificate(db, battery.battery_id)
    records = db.query(SupplyChainRecord).filter(
        SupplyChainRecord.battery_id == battery.battery_id
    ).order_by(SupplyChainRecord.stage_order).all()
    return {
        "battery_id": battery.battery_id,
        "passport_created_at": battery.created_at.isoformat() if battery.created_at else None,
        "certificate_submitted_at": certificate.created_at.isoformat() if certificate and certificate.created_at else None,
        "certificate_status": certificate.status if certificate else "not_issued",
        "certificate_reviewed_at": (
            (certificate.reviewed_at or certificate.issue_date).isoformat()
            if certificate and (certificate.reviewed_at or certificate.issue_date)
            else None
        ),
        "certificate_issued_at": certificate.issue_date.isoformat() if certificate and certificate.issue_date else None,
        "label_activated_at": certificate.label_activated_at.isoformat() if certificate and certificate.label_activated_at else None,
        "stages": [_stage_record_payload(record) for record in records],
    }


@app.get("/api/health")
def health():
    return api_response(data={"service": f"{APP_NAME} v{APP_VERSION}", "mode": "carbon-passport"})


@app.get("/metrics", include_in_schema=False)
def metrics(request: Request, authorization: str = Header("")):
    client = request.client.host if request.client else ""
    supplied = authorization.removeprefix("Bearer ").strip()
    local = client in {"127.0.0.1", "::1", "testclient"}
    allowed = bool(METRICS_TOKEN and supplied and secrets.compare_digest(METRICS_TOKEN, supplied))
    if not local and not allowed:
        raise HTTPException(403, "metrics access denied")
    return PlainTextResponse(generate_latest(), media_type=CONTENT_TYPE_LATEST)


def _chain_runtime_status():
    configured_v4 = bool(CHAIN_V4_RELAYER_RPC_URLS and CHAIN_V4_TARGET_CONTRACT_ADDRESS)
    return observe_network(
        rpc_urls=CHAIN_V4_RELAYER_RPC_URLS or (CHAIN_RPC_URL,),
        chain_id=CHAIN_V4_TARGET_CHAIN_ID or CHAIN_EXPECTED_ID,
        contract_address=CHAIN_V4_TARGET_CONTRACT_ADDRESS,
        enabled=configured_v4 or CHAIN_ENABLED,
        runtime_keccak=CHAIN_V4_RUNTIME_KECCAK,
    )


@app.get("/api/chain/network")
def chain_network_status(user: User = Depends(get_current_user)):
    return api_response(data=_chain_runtime_status())


@app.get("/api/system/status")
def system_status(user: User = Depends(require_role("regulator")), db: Session = Depends(get_db)):
    database_ok = True
    try:
        db.query(Battery.id).limit(1).all()
    except Exception:
        database_ok = False

    demo_battery_count = db.query(Battery).filter(Battery.data_quality == "demonstration").count()
    return api_response(data={
        "database": {"connected": database_ok, "engine": engine.dialect.name},
        "blockchain": _chain_runtime_status(),
        "hash_records": db.query(CarbonBlock).count(),
        "outbox": {
            "pending": db.query(ChainOutbox).filter(ChainOutbox.status == "PENDING").count(),
            "failed": db.query(ChainOutbox).filter(ChainOutbox.status.in_(["MANUAL_REVIEW", "CONFLICT"])).count(),
        },
        "confirmed_transactions": db.query(ChainTransaction).filter(ChainTransaction.status == "CONFIRMED").count(),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "data_quality": {
            "scope": "approved enterprise aggregates",
            "source_type": "certificate_ledger",
            "verification_level": "signed_certificate_and_review",
            "simulated_records": demo_battery_count,
        },
    })


@app.get("/api/regulator/blockchain/operations")
def blockchain_operations(
    user: User = Depends(require_role("regulator")), db: Session = Depends(get_db)
):
    outbox_counts = {
        status: count for status, count in db.query(
            ChainOutbox.status, func.count(ChainOutbox.id)
        ).group_by(ChainOutbox.status).all()
    }
    transaction_rows = db.query(ChainTransaction, ChainOutbox, ChainReceipt, ChainAnchorIntent, EvidenceSeries).join(
        ChainOutbox, ChainTransaction.outbox_id == ChainOutbox.id
    ).outerjoin(
        ChainReceipt, ChainReceipt.transaction_id == ChainTransaction.id
    ).join(
        ChainAnchorIntent, ChainAnchorIntent.id == ChainOutbox.intent_id
    ).join(
        EvidencePackage, EvidencePackage.package_id == ChainAnchorIntent.package_id
    ).join(
        EvidenceSeries, EvidenceSeries.series_id == EvidencePackage.series_id
    ).order_by(desc(ChainTransaction.created_at)).limit(50).all()
    failed = db.query(ChainOutbox).filter(
        ChainOutbox.status.in_(["MANUAL_REVIEW", "CONFLICT"])
    ).order_by(desc(ChainOutbox.created_at)).limit(20).all()
    now = datetime.now(timezone.utc)
    oldest_pending = db.query(ChainOutbox).filter(
        ChainOutbox.status.in_(["PENDING", "LEASED", "SIGNED", "SUBMITTED", "RETRY_WAIT"])
    ).order_by(ChainOutbox.created_at).first()
    oldest_pending_seconds = None
    if oldest_pending and oldest_pending.created_at:
        created_at = oldest_pending.created_at
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        oldest_pending_seconds = max(0, int((now - created_at).total_seconds()))
    return api_response(data={
        "network": _chain_runtime_status(),
        "summary": {
            "outbox": outbox_counts,
            "confirmed_transactions": db.query(ChainTransaction).filter(
                ChainTransaction.status == "CONFIRMED"
            ).count(),
            "matched_reconciliations": db.query(ChainReconciliationRun).filter(
                ChainReconciliationRun.status == "MATCHED"
            ).count(),
            "mismatched_reconciliations": db.query(ChainReconciliationRun).filter(
                ChainReconciliationRun.status == "MISMATCH"
            ).count(),
            "oldest_pending_seconds": oldest_pending_seconds,
            "attention_required": bool(failed) or bool(oldest_pending_seconds and oldest_pending_seconds > 300),
        },
        "transactions": [{
            "tx_hash": _hex_bytes(transaction.tx_hash),
            "event_type": event.operation_type,
            "aggregate_id": event.intent_id,
            "package_id": intent.package_id,
            "subject_id": series.subject_id,
            "status": transaction.status,
            "receipt_status": receipt.receipt_status if receipt else None,
            "block_number": int(receipt.block_number) if receipt else None,
            "gas_used": int(receipt.gas_used) if receipt else None,
            "submitted_at": _iso_datetime(transaction.submitted_at),
            "confirmed_at": receipt.observed_at.isoformat() if receipt and receipt.observed_at else None,
        } for transaction, event, receipt, intent, series in transaction_rows],
        "failed_events": [{
            "id": event.id,
            "event_type": event.operation_type,
            "aggregate_id": event.intent_id,
            "status": event.status,
            "attempts": event.attempt_count,
            "last_error": event.last_error_detail,
            "created_at": event.created_at.isoformat() if event.created_at else None,
        } for event in failed],
    })


@app.post("/api/regulator/blockchain/outbox/{event_id}/retry")
def retry_blockchain_event(
    event_id: str, user: User = Depends(require_permission("blockchain:operate")), db: Session = Depends(get_db)
):
    event = db.get(ChainOutbox, event_id)
    if not event:
        raise HTTPException(404, "链上事件不存在")
    if event.status not in {"MANUAL_REVIEW", "CONFLICT"}:
        raise HTTPException(409, "仅永久失败且尚未取得链上回执的事件可人工重试")
    event.status = "PENDING"
    event.attempt_count = 0
    event.next_attempt_at = None
    event.lease_token = None
    event.lease_until = None
    event.last_error_code = None
    event.last_error_detail = None
    _add_audit(db, user.id, "chain_intent_retry", event.intent_id, event.id)
    db.commit()
    return api_response(message="链上事件已重新进入待处理队列")


def _build_regulator_dashboard_payload(db: Session) -> dict:
    bats = db.query(Battery).order_by(desc(Battery.created_at)).all()
    # Fetch certificate payloads once. The prior per-battery latest-certificate
    # lookup turned the 840-record dashboard into an N+1 query pattern.
    latest_certificates: dict[str, CertificateRequest] = {}
    for certificate in db.query(CertificateRequest).order_by(
        CertificateRequest.battery_id, desc(CertificateRequest.created_at)
    ).all():
        latest_certificates.setdefault(certificate.battery_id, certificate)
    approved_certs = db.query(CertificateRequest).filter(CertificateRequest.status == "approved").count()
    enterprise_count = db.query(User).filter(User.role == "enterprise", User.approved == True).count()
    hash_record_count = db.query(CarbonBlock).count()
    confirmed_transaction_count = db.query(ChainTransaction).filter(ChainTransaction.status == "CONFIRMED").count()

    grade_dist = {"A+": 0, "A": 0, "B": 0, "C": 0, "D": 0}
    type_dist = {}
    for battery in bats:
        grade = _grade(battery.carbon_per_kwh or 0)
        if grade in grade_dist:
            grade_dist[grade] += 1
        type_dist[battery.battery_type] = type_dist.get(battery.battery_type, 0) + 1

    compliant_count = sum(
        1
        for battery in bats
        if (latest := latest_certificates.get(battery.battery_id))
        and rule_conformity(latest.battery_data or {})["is_conforming"]
    )
    stage_rows = db.query(CarbonBlock.stage, func.count(CarbonBlock.id)).group_by(CarbonBlock.stage).all()

    recent = [_battery_governance_payload(b, db) for b in bats[:10]]
    role_rows = db.query(User.supply_chain_role, func.count(User.id)).filter(
        User.role == "enterprise", User.approved == True
    ).group_by(User.supply_chain_role).all()
    region_rows = db.query(User.province_code, User.province, func.count(User.id)).filter(
        User.role == "enterprise", User.approved == True
    ).group_by(User.province_code, User.province).all()
    return {
        "compliance_rate": round(compliant_count / len(bats) * 100, 1) if bats else 0,
        "total_batteries": len(bats),
        "total_enterprises": enterprise_count,
        "total_hash_records": hash_record_count,
        # Hash-chain records are not blockchain transactions. Keep legacy field truthful.
        "total_blocks_onchain": confirmed_transaction_count,
        "approved_certificates": approved_certs,
        "green_grade_distribution": grade_dist,
        "battery_type_distribution": type_dist,
        "supply_chain_role_distribution": {role or DEFAULT_SUPPLY_CHAIN_ROLE: count for role, count in role_rows},
        "regional_distribution": {
            (province or province_code or "未标注地区"): count
            for province_code, province, count in region_rows
        },
        "stage_record_distribution": {stage: count for stage, count in stage_rows},
        "recent_batteries": recent,
        "battery_list": recent,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "data_quality": {
            "scope": "published passport aggregates",
            "source_type": "certificate_ledger",
            "verification_level": "public_signature",
            "simulated_records": sum(1 for item in bats if item.data_quality == "demonstration"),
        },
    }


@app.get("/api/public/dashboard")
def public_dashboard(db: Session = Depends(get_db)):
    """Return only publishable, aggregate dashboard data for unauthenticated visitors."""
    approved_ids = [
        row[0]
        for row in db.query(CertificateRequest.battery_id)
        .filter(CertificateRequest.status == "approved")
        .distinct()
        .all()
    ]
    passport_count = (
        db.query(func.count(Battery.id))
        .filter(Battery.battery_id.in_(approved_ids))
        .scalar()
        if approved_ids
        else 0
    )

    stage_rows = (
        db.query(CarbonBlock.stage, func.count(CarbonBlock.id))
        .filter(CarbonBlock.battery_id.in_(approved_ids))
        .group_by(CarbonBlock.stage)
        .all()
        if approved_ids
        else []
    )
    # Public geography is derived from the reviewed enterprise province, not
    # from a free-form factory location or a hard-coded province map.
    region_rows = (
        db.query(User.province_code, User.province, func.count(func.distinct(Battery.id)))
        .join(Battery, Battery.passport_owner_enterprise_id == User.enterprise_id)
        .filter(
            User.role == "enterprise",
            User.approved == True,
            Battery.battery_id.in_(approved_ids),
        )
        .group_by(User.province_code, User.province)
        .all()
        if approved_ids
        else []
    )
    regional_distribution = {
        (province or province_code or "未标注地区"): count
        for province_code, province, count in region_rows
    }
    record_count = sum(count for _, count in stage_rows)
    regional_distribution = {
        province: round((count / max(1, passport_count)) * 100)
        for province, count in regional_distribution.items()
    }
    return api_response(data={
        # Public clients receive ratios only. Enterprise names, battery counts,
        # grades, roles and city/district locations stay behind authenticated APIs.
        "province_coverage_rate": round((len(regional_distribution) / 34) * 100),
        "top_province_share": max(regional_distribution.values(), default=0),
        "lifecycle_record_density": round(record_count / max(1, passport_count), 1),
        "regional_distribution": regional_distribution,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    })


def _publish_regulator_dashboard_snapshot(payload: dict) -> None:
    global _regulator_dashboard_snapshot
    with _regulator_dashboard_lock:
        _regulator_dashboard_snapshot = deepcopy(payload)


def _read_regulator_dashboard_snapshot() -> dict | None:
    with _regulator_dashboard_lock:
        return deepcopy(_regulator_dashboard_snapshot)


def _refresh_regulator_dashboard_snapshot() -> None:
    db = SessionLocal()
    try:
        payload = _build_regulator_dashboard_payload(db)
        _publish_regulator_dashboard_snapshot(payload)
        logger.debug("监管总览后台聚合完成: generated_at=%s", payload["generated_at"])
    except Exception:
        logger.exception("监管总览后台聚合失败，继续保留上一份有效快照")
    finally:
        db.close()


def _regulator_dashboard_refresh_loop(stop_event: Event) -> None:
    while not stop_event.wait(DASHBOARD_REFRESH_SECONDS):
        _refresh_regulator_dashboard_snapshot()


@app.get("/api/dashboard")
def dashboard(user: User = Depends(require_permission("governance:view")), db: Session = Depends(get_db)):
    if IS_PRODUCTION:
        snapshot = _read_regulator_dashboard_snapshot()
        if snapshot is not None:
            return api_response(data=snapshot)
    payload = _build_regulator_dashboard_payload(db)
    if IS_PRODUCTION:
        _publish_regulator_dashboard_snapshot(payload)
    return api_response(data=payload)


@app.get("/api/regulator/map")
def regulator_map(user: User = Depends(require_permission("governance:view")), db: Session = Depends(get_db)):
    """Return regulator-only enterprise locations for the full-screen map."""
    users = db.query(User).filter(User.role == "enterprise", User.approved == True).order_by(User.enterprise_name).all()
    locations = []
    regional = {}
    enterprise_lookup = {}
    city_anchor = {
        "常州市": (119.974, 31.811), "合肥市": (117.227, 31.820), "宜宾市": (104.643, 28.752),
        "赣州市": (114.935, 25.831), "长沙市": (112.938, 28.228), "惠州市": (114.417, 23.111),
        "上海市": (121.474, 31.230), "宁波市": (121.550, 29.874), "广州市": (113.264, 23.129),
        "北京市": (116.407, 39.904), "武汉市": (114.305, 30.593), "重庆市": (106.551, 29.564),
        "南京市": (118.796, 32.060), "青岛市": (120.382, 36.067), "厦门市": (118.089, 24.479),
        "洛阳市": (112.454, 34.619), "韶关市": (113.597, 24.810), "杭州市": (120.155, 30.274),
    }
    seen_names = set()
    for item in sorted(users, key=lambda row: (row.enterprise_id or "").startswith("ENT_")):
        name = item.enterprise_name or item.enterprise_id
        if name in seen_names:
            continue
        seen_names.add(name)
        province = item.province or "未标注"
        regional[province] = regional.get(province, 0) + 1
        # City centroids are not enterprise coordinates. Only reviewed coordinates
        # stored on the identity may be exposed to the regulator map.
        lon = getattr(item, "longitude", None)
        lat = getattr(item, "latitude", None)
        geo_precision = "reviewed_coordinate" if lon is not None and lat is not None else (
            "district_label" if item.district else "unknown"
        )
        anchor = (lon, lat) if lon is not None and lat is not None else city_anchor.get(item.city or "")
        payload = {
            "enterprise_id": item.enterprise_id, "name": name,
            "supply_chain_role": item.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE,
            "geo_precision": geo_precision,
            "province_code": item.province_code, "city_code": item.city_code,
            "district_code": item.district_code,
            "data_quality": item.data_quality, "source_type": item.source_type,
            "verification_level": item.verification_level,
            "anchor_lon": anchor[0] if anchor else None,
            "anchor_lat": anchor[1] if anchor else None,
            "province": province, "city": item.city or "未标注", "district": item.district or "未标注",
            "street": item.street or "未标注", "lon": lon, "lat": lat,
        }
        locations.append(payload)
        enterprise_lookup[item.enterprise_id] = payload
    stage_order = ["material_supplier", "battery_manufacturer", "logistics_provider", "operating_enterprise", "second_life_enterprise", "recycler"]
    route_counts = {}
    for battery in db.query(Battery).all():
        assignments = battery.stage_assignments or {}
        for index in range(len(stage_order) - 1):
            source = enterprise_lookup.get(assignments.get(stage_order[index]))
            target = enterprise_lookup.get(assignments.get(stage_order[index + 1]))
            if not source or not target or source is target or source.get("anchor_lon") is None or target.get("anchor_lon") is None:
                continue
            key = (source["enterprise_id"], target["enterprise_id"], index + 1)
            route_counts[key] = route_counts.get(key, 0) + 1
    routes = [{"from_enterprise_id": key[0], "to_enterprise_id": key[1], "from": [enterprise_lookup[key[0]]["anchor_lon"], enterprise_lookup[key[0]]["anchor_lat"]], "to": [enterprise_lookup[key[1]]["anchor_lon"], enterprise_lookup[key[1]]["anchor_lat"]], "stage_order": key[2], "count": count} for key, count in route_counts.items()]
    return api_response(data={"locations": locations, "regional_distribution": regional, "routes": routes})


@app.get("/api/enterprise/batteries/paged")
def enterprise_batteries_paged(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100), search: str = "",
    battery_type: str = "", user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db)
):
    query = _owned_batteries(db, user.enterprise_id)
    if search:
        query = query.filter(Battery.battery_id.contains(search.strip()))
    if battery_type:
        query = query.filter(Battery.battery_type == battery_type)
    total = query.count()
    items = query.order_by(desc(Battery.created_at)).offset((page - 1) * page_size).limit(page_size).all()
    battery_ids = [item.battery_id for item in items]
    statuses = {}
    if battery_ids:
        records = db.query(CertificateRequest).filter(
            CertificateRequest.battery_id.in_(battery_ids)
        ).order_by(desc(CertificateRequest.created_at)).all()
        for record in records:
            statuses.setdefault(record.battery_id, record.status)
    payloads = []
    for item in items:
        payload = _battery_payload(item)
        payload["certificate_status"] = statuses.get(item.battery_id)
        payloads.append(payload)
    return api_response(data={"items": payloads, "page": page, "page_size": page_size, "total": total})


@app.get("/api/enterprise/certificates/paged")
def enterprise_certificates_paged(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100), status: str = "",
    search: str = "", user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db)
):
    query = db.query(CertificateRequest).filter(CertificateRequest.enterprise_id == user.enterprise_id)
    if status:
        query = query.filter(CertificateRequest.status == status)
    if search:
        query = query.filter(CertificateRequest.battery_id.contains(search.strip()))
    total = query.count()
    items = query.order_by(desc(CertificateRequest.created_at)).offset((page - 1) * page_size).limit(page_size).all()
    return api_response(data={"items": [_certificate_payload(item) for item in items], "page": page, "page_size": page_size, "total": total})


@app.get("/api/enterprise/dashboard")
def enterprise_dashboard(user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db)):
    role = user.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE
    if role != "battery_manufacturer":
        assigned_ids = _assigned_battery_ids(db, role, user.enterprise_id)
        record_query = db.query(SupplyChainRecord).filter(
            SupplyChainRecord.enterprise_id == user.enterprise_id,
            SupplyChainRecord.stage == role_definition(role)["stage"],
        )
        approved_records = record_query.filter(SupplyChainRecord.status == "approved").count()
        pending_records = record_query.filter(SupplyChainRecord.status == "pending").count()
        rejected_records = record_query.filter(SupplyChainRecord.status == "rejected").count()
        compliant_records = record_query.filter(
            SupplyChainRecord.status == "approved", SupplyChainRecord.compliant == True,
        ).count()
        available_ids = assigned_ids
        if role != "material_supplier" and assigned_ids:
            available_ids = [row[0] for row in db.query(CertificateRequest.battery_id).filter(
                CertificateRequest.battery_id.in_(assigned_ids),
                CertificateRequest.status == "approved",
                CertificateRequest.label_activated_at != None,
            ).distinct().all()]
        return api_response(data={
            "total_batteries": len(assigned_ids),
            "avg_carbon_per_kwh": 0,
            "approved_certificates": 0,
            "pending_certificates": 0,
            "available_passports": len(available_ids),
            "approved_stage_records": approved_records,
            "pending_stage_records": pending_records,
            "rejected_stage_records": rejected_records,
            "stage_compliance_rate": round(compliant_records / approved_records * 100, 1) if approved_records else 0,
            "supply_chain_role": role,
            "supply_chain_role_label": role_definition(role)["label"],
        })
    battery_query = _owned_batteries(db, user.enterprise_id)
    total_batteries = battery_query.count()
    avg_carbon = battery_query.with_entities(func.avg(Battery.carbon_per_kwh)).scalar() or 0
    certificate_query = db.query(CertificateRequest).filter(
        CertificateRequest.enterprise_id == user.enterprise_id
    )
    approved = certificate_query.filter(CertificateRequest.status == "approved").count()
    pending = certificate_query.filter(CertificateRequest.status == "pending").count()
    return api_response(data={
        "total_batteries": total_batteries,
        "avg_carbon_per_kwh": round(float(avg_carbon), 2),
        "approved_certificates": approved,
        "pending_certificates": pending,
        "available_passports": total_batteries,
        "approved_stage_records": 0,
        "pending_stage_records": 0,
        "rejected_stage_records": 0,
        "stage_compliance_rate": 0,
        "supply_chain_role": user.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE,
        "supply_chain_role_label": role_definition(user.supply_chain_role)["label"],
    })


@app.get("/api/enterprise/supply-chain/partners")
def enterprise_supply_chain_partners(
    user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db),
):
    if (user.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE) != "battery_manufacturer":
        raise HTTPException(403, "只有动力电池制造商可以配置护照参与企业")
    partners = db.query(User).filter(
        User.role == "enterprise",
        User.approved == True,
        User.supply_chain_role.in_(ASSIGNABLE_ROLES),
    ).order_by(User.supply_chain_role, User.enterprise_name).all()
    return api_response(data=[{
        "enterprise_id": partner.enterprise_id,
        "enterprise_name": partner.enterprise_name or partner.enterprise_id,
        "supply_chain_role": partner.supply_chain_role,
        "supply_chain_role_label": role_definition(partner.supply_chain_role)["label"],
    } for partner in partners])


@app.put("/api/enterprise/passports/{battery_id}/assignments")
def update_passport_assignments(
    battery_id: str, req: StageAssignmentRequest,
    user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db),
):
    battery = db.query(Battery).filter_by(battery_id=battery_id).first()
    if not battery:
        raise HTTPException(404, "电池护照不存在")
    if ((user.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE) != "battery_manufacturer"
            or _battery_owner_id(battery) != user.enterprise_id):
        raise HTTPException(403, "只有护照所属制造商可以配置参与企业")
    assignments = dict(battery.stage_assignments or {})
    for role, enterprise_id in req.assignments.items():
        if role not in ASSIGNABLE_ROLES:
            raise HTTPException(400, f"不支持的供应链角色: {role}")
        existing = db.query(SupplyChainRecord).filter_by(
            battery_id=battery_id, stage=role_definition(role)["stage"]
        ).first()
        if existing and assignments.get(role) != enterprise_id:
            raise HTTPException(409, f"{role_definition(role)['stage_label']}已有声明，不能更换责任企业")
        partner = db.query(User).filter_by(
            role="enterprise", enterprise_id=enterprise_id,
            supply_chain_role=role, approved=True,
        ).first()
        if not partner:
            raise HTTPException(400, f"所选企业不具备{role_definition(role)['label']}资格")
        assignments[role] = enterprise_id
    battery.stage_assignments = assignments
    _add_audit(
        db, user.id, "passport_assignments_update", battery_id,
        json.dumps(req.assignments, ensure_ascii=False, sort_keys=True),
    )
    db.commit()
    return api_response(
        data=_stage_assignments_payload(db, battery),
        message="供应链责任企业配置已更新",
    )


@app.get("/api/enterprise/passports")
def enterprise_passports(
    search: str = "", page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
    scope: str = Query("all", pattern="^(active|history|all)$"),
    user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db),
):
    query = db.query(Battery)
    role = user.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE
    if role == "battery_manufacturer":
        query = query.filter(or_(
            Battery.passport_owner_enterprise_id == user.enterprise_id,
            and_(Battery.passport_owner_enterprise_id == None,
                 Battery.battery_id.contains(f"_{user.enterprise_id}_")),
        ))
    else:
        assigned_ids = _assigned_battery_ids(db, role, user.enterprise_id)
        query = query.filter(Battery.battery_id.in_(assigned_ids))
        if role != "material_supplier":
            eligible_ids = [row[0] for row in db.query(CertificateRequest.battery_id).filter(
                CertificateRequest.status == "approved",
                CertificateRequest.label_activated_at != None,
            ).distinct().all()]
            query = query.filter(Battery.battery_id.in_(eligible_ids))
    if search:
        query = query.filter(Battery.battery_id.contains(search.strip()))
    if role != "battery_manufacturer" and scope != "all":
        current_stage = role_definition(role)["stage"]
        candidates = query.order_by(desc(Battery.created_at)).all()
        scoped_ids = []
        for candidate in candidates:
            own_record = db.query(SupplyChainRecord).filter_by(
                battery_id=candidate.battery_id,
                stage=current_stage,
                enterprise_id=user.enterprise_id,
            ).first()
            if scope == "history":
                if own_record and own_record.status == "approved":
                    scoped_ids.append(candidate.battery_id)
                continue
            if own_record and own_record.status in ("pending", "rejected"):
                scoped_ids.append(candidate.battery_id)
                continue
            if own_record and own_record.status == "approved":
                continue
            if role == "material_supplier":
                certificate = _latest_certificate(db, candidate.battery_id)
                ready = not certificate or certificate.status != "approved"
            else:
                ready, _reason = _downstream_submission_ready(db, candidate, role)
            if ready:
                scoped_ids.append(candidate.battery_id)
        query = query.filter(Battery.battery_id.in_(scoped_ids))
    total = query.count()
    batteries = query.order_by(desc(Battery.created_at)).offset((page - 1) * page_size).limit(page_size).all()
    ids = [battery.battery_id for battery in batteries]
    records = db.query(SupplyChainRecord).filter(SupplyChainRecord.battery_id.in_(ids)).all() if ids else []
    grouped = {}
    viewer_stage_order = _role_stage_order(user)
    for record in records:
        if record.stage_order < viewer_stage_order or (
            record.stage_order == viewer_stage_order
            and record.enterprise_id == user.enterprise_id
        ):
            grouped.setdefault(record.battery_id, []).append(_stage_record_payload(record, user))
    items = []
    for battery in batteries:
        payload = _battery_governance_payload(battery, db)
        if role == "material_supplier":
            payload["grade"] = "N/A"
            payload["compliance"] = "unavailable"
        certificate = _latest_certificate(db, battery.battery_id)
        payload["certificate_status"] = certificate.status if certificate else "not_issued"
        payload["label_activated_at"] = certificate.label_activated_at.isoformat() if certificate and certificate.label_activated_at else None
        payload["is_owner"] = _battery_owner_id(battery) == user.enterprise_id
        payload["assignments"] = _stage_assignments_payload(db, battery) if role == "battery_manufacturer" else {}
        if role == "battery_manufacturer":
            ready, reason = True, ""
        elif role == "material_supplier":
            ready = not certificate or certificate.status != "approved"
            reason = "证书已签发，上游材料声明已冻结" if not ready else ""
        else:
            ready, reason = _downstream_submission_ready(db, battery, role)
        own_record = next((record for record in records if (
            record.battery_id == battery.battery_id
            and record.stage == role_definition(role)["stage"]
            and record.enterprise_id == user.enterprise_id
        )), None)
        if own_record and own_record.status == "pending":
            ready, reason = False, "本阶段声明正在监管审核中"
        elif own_record and own_record.status == "approved" and role != "material_supplier":
            ready, reason = False, "本阶段已审核完成"
        payload["collaboration_ready"] = ready
        payload["collaboration_block_reason"] = reason
        payload["stages"] = sorted(grouped.get(battery.battery_id, []), key=lambda item: item["stage_order"])
        items.append(payload)
    return api_response(data={"items": items, "page": page, "page_size": page_size, "total": total})


@app.get("/api/enterprise/supply-chain/records")
def enterprise_stage_records(
    battery_id: str, user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db),
):
    battery = db.query(Battery).filter(Battery.battery_id == battery_id).first()
    if not battery:
        raise HTTPException(404, "电池护照不存在")
    if not _user_participates_in_battery(user, battery):
        raise HTTPException(403, "该电池护照未指派给本企业")
    records = db.query(SupplyChainRecord).filter(
        SupplyChainRecord.battery_id == battery_id,
        _enterprise_visible_stage_filter(user),
    ).order_by(SupplyChainRecord.stage_order).all()
    return api_response(data={
        "passport": _battery_governance_payload(battery, db),
        "records": [_stage_record_payload(record, user) for record in records],
    })


@app.post("/api/enterprise/supply-chain/records")
def submit_stage_record(
    req: SupplyChainRecordRequest,
    user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db),
):
    if not user.approved:
        raise HTTPException(403, "企业未通过审核")
    battery = db.query(Battery).filter(Battery.battery_id == req.battery_id).first()
    if not battery:
        raise HTTPException(404, "电池护照不存在，请由制造商先创建护照")
    role = user.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE
    definition = role_definition(role)
    if role == "battery_manufacturer" and _battery_owner_id(battery) != user.enterprise_id:
        raise HTTPException(403, "制造商只能维护本企业创建的电池护照")
    if role != "battery_manufacturer" and _assigned_enterprise_id(battery, role) != user.enterprise_id:
        raise HTTPException(403, "该电池护照未指派给本企业处理")
    certificate = _latest_certificate(db, battery.battery_id)
    if role == "material_supplier":
        if certificate and certificate.status == "approved":
            raise HTTPException(409, "证书已签发，上游材料声明已冻结")
    elif role == "battery_manufacturer":
        raise HTTPException(409, "制造阶段声明随护照申报维护，请使用制造商申报流程")
    else:
        ready, reason = _downstream_submission_ready(db, battery, role)
        if not ready:
            raise HTTPException(409, reason)
    normalized_intensity = Decimal(str(req.declared_carbon_kg)) / max(
        Decimal(str(battery.capacity_kwh or 1)), Decimal("1")
    )
    normalized_intensity = normalized_intensity.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
    grade = _grade(normalized_intensity)
    declared_json = int(req.declared_carbon_kg) if req.declared_carbon_kg == req.declared_carbon_kg.to_integral_value() else str(req.declared_carbon_kg)
    private_data = {
        "declared_carbon_kg": declared_json,
        "normalized_intensity": format(normalized_intensity, "f"),
        "activity_data": req.activity_data,
        "evidence_reference": req.evidence_reference,
    }
    digest = hashlib.sha256(json.dumps({
        "battery_id": battery.battery_id,
        "enterprise_id": user.enterprise_id,
        "stage": definition["stage"],
        "private_data": private_data,
    }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    record = db.query(SupplyChainRecord).filter_by(
        battery_id=battery.battery_id,
        stage=definition["stage"],
        enterprise_id=user.enterprise_id,
    ).first()
    if record and record.status == "pending":
        raise HTTPException(409, "本阶段声明正在监管审核中，不可重复提交")
    if record and record.status == "approved":
        raise HTTPException(409, "本阶段声明已审核完成，不可覆盖")
    if record:
        record.grade = grade
        record.compliant = stage_rule_conformity(private_data)
        record.data_hash = digest
        record.private_data = private_data
        record.status = "pending"
        record.reviewed_at = None
    else:
        record = SupplyChainRecord(
            id=str(uuid.uuid4()), battery_id=battery.battery_id,
            stage=definition["stage"], stage_order=definition["stage_order"],
            enterprise_id=user.enterprise_id,
            organization_name=user.enterprise_name or user.enterprise_id,
            grade=grade, compliant=stage_rule_conformity(private_data),
            data_hash=digest, private_data=private_data, status="pending",
        )
        db.add(record)
    operation_id = f"{ROLE_EVENT[user.supply_chain_role]}:{record.id}"
    try:
        signed_stage = prepare_operation(
            db=db, operator_id=user.id, passport_id=battery.battery_id,
            role=user.supply_chain_role, event_type=ROLE_EVENT[user.supply_chain_role],
            operation_id=operation_id,
            evidence={"record_id": record.id, "data_hash": digest,
                      "enterprise_id": user.enterprise_id, "stage": definition["stage"]},
        )
    except (RuntimeError, SigningServiceUnavailable) as exc:
        db.rollback()
        raise HTTPException(503, "组织签名服务暂不可用，阶段声明未提交") from exc
    private_data["signed_operation_id"] = operation_id
    record.private_data = private_data
    db.add(signed_stage)
    _add_audit(db, user.id, "supply_chain_stage_submit", battery.battery_id,
               f"提交{definition['stage_label']}声明，摘要={digest[:12]}")
    db.commit()
    db.refresh(record)
    return api_response(data=_stage_record_payload(record, user), message="阶段声明已提交监管审核")


@app.post("/api/enterprise/passports/{battery_id}/activate-label")
def activate_passport_label(
    battery_id: str, user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db),
):
    battery = db.query(Battery).filter(Battery.battery_id == battery_id).first()
    if not battery:
        raise HTTPException(404, "电池护照不存在")
    if (user.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE) != "battery_manufacturer" or _battery_owner_id(battery) != user.enterprise_id:
        raise HTTPException(403, "只有护照所属制造商可以激活二维码标识")
    certificate = _latest_certificate(db, battery_id)
    if not certificate or certificate.status != "approved":
        raise HTTPException(409, "证书尚未由监管签发")
    if not certificate.label_activated_at:
        certificate.label_activated_at = datetime.now(timezone.utc)
        _add_audit(db, user.id, "passport_label_activated", battery_id,
                   "制造商确认二维码标识已安装，护照进入下游流转")
        db.commit()
    return api_response(data=_passport_workflow_payload(db, battery), message="二维码标识已激活，下游协作已开放")


@app.post("/api/enterprise/passports/{battery_id}/transfer-responsibility")
def transfer_passport_responsibility(
    battery_id: str, req: ResponsibilityTransferRequest,
    user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db),
):
    battery = db.query(Battery).filter_by(battery_id=battery_id).first()
    if not battery:
        raise HTTPException(404, "电池护照不存在")
    role = user.supply_chain_role or DEFAULT_SUPPLY_CHAIN_ROLE
    role_to_organization = {
        "battery_manufacturer": "ORG-MANUFACTURER", "logistics_provider": "ORG-LOGISTICS",
        "operating_enterprise": "ORG-OPERATOR", "second_life_enterprise": "ORG-SECOND-LIFE",
        "recycler": "ORG-RECYCLER",
    }
    organization_to_role = {value: key for key, value in role_to_organization.items()}
    latest_transfer = db.query(SignedBusinessOperation).filter(
        SignedBusinessOperation.resource_id == battery_id,
        SignedBusinessOperation.operation_type == "responsibility.transfer.outgoing",
        SignedBusinessOperation.status.in_(("submitted", "confirmed")),
    ).order_by(desc(SignedBusinessOperation.created_at)).first()
    current_role = (
        organization_to_role.get(latest_transfer.payload_json["counterparty_organization_id"])
        if latest_transfer else "battery_manufacturer"
    )
    if role != current_role:
        raise HTTPException(403, "只有当前责任组织可以发起责任交接")
    if latest_transfer and latest_transfer.status == "submitted":
        # Business transfer signatures remain ``submitted`` after the signer
        # service accepts them. Progression is gated by the handover Evidence
        # package that carries both attestations and its V4 anchor, rather
        # than by a status transition that this product flow does not emit.
        transfer_operation_id = (latest_transfer.payload_json or {}).get("operation_id")
        handover_series = db.query(EvidenceSeries).filter_by(
            operation_id=transfer_operation_id,
        ).one_or_none() if transfer_operation_id else None
        handover_package = (
            db.query(EvidencePackage).filter_by(series_id=handover_series.series_id).one_or_none()
            if handover_series else None
        )
        handover_anchor = (
            db.query(ChainAnchorIntent).join(
                ChainOutbox, ChainOutbox.intent_id == ChainAnchorIntent.id
            ).filter(
                ChainAnchorIntent.package_id == handover_package.package_id,
                ChainOutbox.status == "CONFIRMED",
            ).first()
            if handover_package else None
        )
        if not handover_package or handover_package.status != "FINALIZED" or not handover_anchor:
            raise HTTPException(409, "已有责任交接等待 Evidence 与联盟链确认")
    allowed_next = {
        "battery_manufacturer": "logistics_provider",
        "logistics_provider": "operating_enterprise",
        "operating_enterprise": "second_life_enterprise",
        "second_life_enterprise": "recycler",
    }
    if allowed_next.get(current_role) != req.to_role:
        raise HTTPException(409, "责任交接不符合生命周期顺序")
    if _assigned_enterprise_id(battery, req.to_role) == "":
        raise HTTPException(409, "接收责任企业尚未配置")
    if role == "battery_manufacturer":
        certificate = _latest_certificate(db, battery_id)
        if not certificate or certificate.status != "approved" or not certificate.label_activated_at:
            raise HTTPException(409, "证书与二维码标识尚未完成签发激活")
    else:
        record = db.query(SupplyChainRecord).filter_by(
            battery_id=battery_id, stage=role_definition(role)["stage"], status="approved"
        ).first()
        if not record:
            raise HTTPException(409, "当前生命周期阶段尚未审核完成")
    state_by_role = {
        "logistics_provider": "IN_LOGISTICS", "operating_enterprise": "IN_OPERATION",
        "second_life_enterprise": "IN_SECOND_LIFE", "recycler": "IN_RECYCLING",
    }
    try:
        outgoing, incoming = prepare_responsibility_transfer(
            db=db, operator_id=user.id, passport_id=battery_id, from_role=current_role,
            to_role=req.to_role, next_state=state_by_role[req.to_role],
            evidence={"reference": req.evidence_reference,
                      "from_enterprise_id": user.enterprise_id,
                      "to_enterprise_id": _assigned_enterprise_id(battery, req.to_role)},
        )
    except (RuntimeError, ValueError, SigningServiceUnavailable) as exc:
        db.rollback()
        raise HTTPException(503, "组织双签服务暂不可用，责任交接未提交") from exc
    db.add_all([outgoing, incoming])
    to_user = db.query(User).filter(
        User.enterprise_id == _assigned_enterprise_id(battery, req.to_role),
        User.role == "enterprise", User.approved == True, User.active == True,
    ).first()
    if not to_user:
        db.rollback()
        raise HTTPException(409, "接收责任企业账号尚未完成组织注册")
    try:
        handover_package = create_trusted_handover(
            db=db, from_user=user, to_user=to_user, battery_id=battery_id,
            operation_id=outgoing.payload_json["operation_id"],
            occurred_at=datetime.fromtimestamp(
                outgoing.payload_json["issued_at"], timezone.utc
            ).isoformat().replace("+00:00", "Z"),
            previous_state=outgoing.payload_json["previous_state"],
            next_state=outgoing.payload_json["next_state"],
            reference=outgoing.payload_json["operation_id"],
            router=_evidence_signer_router(),
            transfer_operations=(outgoing, incoming),
        )
    except (RuntimeError, ValueError, SigningServiceUnavailable) as exc:
        db.rollback()
        raise HTTPException(503, "责任交接 Evidence 尚未完成，责任交接未提交") from exc
    _add_audit(db, user.id, "responsibility_transfer_submitted", battery_id,
               f"{current_role} -> {req.to_role}; {req.evidence_reference}")
    db.commit()
    return api_response(data={"status": "signed", "from_role": current_role,
                              "to_role": req.to_role,
                              "operation_id": outgoing.payload_json["operation_id"],
                              "evidence_package_id": handover_package.package_id},
                        message="双方组织签名已完成")


@app.get("/api/regulator/supply-chain/records")
def regulator_stage_records(
    status: str = "", user: User = Depends(require_permission("lifecycle:audit")), db: Session = Depends(get_db),
):
    query = db.query(SupplyChainRecord)
    if status:
        query = query.filter(SupplyChainRecord.status == status)
    records = query.order_by(desc(SupplyChainRecord.created_at)).limit(200).all()
    return api_response(data=[_stage_record_payload(record) for record in records])


@app.get("/api/regulator/passports/{battery_id}/workflow")
def regulator_passport_workflow(
    battery_id: str, user: User = Depends(require_permission("lifecycle:audit")), db: Session = Depends(get_db),
):
    battery = db.query(Battery).filter(Battery.battery_id == battery_id).first()
    if not battery:
        raise HTTPException(404, "电池护照不存在")
    return api_response(data=_passport_workflow_payload(db, battery))


@app.post("/api/regulator/supply-chain/records/{record_id}/audit")
def audit_stage_record(
    record_id: str, req: StageAuditRequest,
    user: User = Depends(require_permission("lifecycle:audit")), db: Session = Depends(get_db),
):
    record = db.get(SupplyChainRecord, record_id)
    if not record:
        raise HTTPException(404, "阶段声明不存在")
    if record.status != "pending":
        raise HTTPException(409, "仅待审核声明可处理")
    record.status = "approved" if req.action == "approve" else "rejected"
    record.reviewed_at = datetime.now(timezone.utc)
    if record.status == "approved":
        operation_id = (record.private_data or {}).get("signed_operation_id")
        release_operation(db, operation_id)
    _add_audit(db, user.id, f"supply_chain_stage_{req.action}", record.battery_id,
               f"{record.stage} -> {record.status}; {req.comment}"[:500])
    db.commit()
    return api_response(data=_stage_record_payload(record), message="阶段声明审核完成")


@app.get("/api/regulator/batteries")
def regulator_batteries_paged(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100), search: str = "",
    enterprise_id: str = "", battery_type: str = "", user: User = Depends(require_permission("governance:view")),
    db: Session = Depends(get_db)
):
    query = db.query(Battery)
    if search:
        query = query.filter(Battery.battery_id.contains(search.strip()))
    if enterprise_id:
        query = query.filter(Battery.passport_owner_enterprise_id == enterprise_id)
    if battery_type:
        query = query.filter(Battery.battery_type == battery_type)
    total = query.count()
    items = query.order_by(desc(Battery.created_at)).offset((page - 1) * page_size).limit(page_size).all()
    return api_response(data={"items": [_battery_governance_payload(item, db) for item in items], "page": page, "page_size": page_size, "total": total})


@app.get("/api/regulator/certificates")
def regulator_certificates_paged(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100), search: str = "",
    status: str = "", enterprise_id: str = "", user: User = Depends(require_permission("certificate:audit")),
    db: Session = Depends(get_db)
):
    query = db.query(CertificateRequest)
    if search:
        query = query.filter(CertificateRequest.battery_id.contains(search.strip()))
    if status:
        query = query.filter(CertificateRequest.status == status)
    if enterprise_id:
        query = query.filter(CertificateRequest.enterprise_id == enterprise_id)
    total = query.count()
    items = query.order_by(desc(CertificateRequest.created_at)).offset((page - 1) * page_size).limit(page_size).all()
    payloads = []
    for item in items:
        payload = _certificate_governance_payload(item)
        enterprise = db.query(User).filter_by(
            role="enterprise", enterprise_id=item.enterprise_id
        ).first()
        payload["enterprise_name"] = enterprise.enterprise_name if enterprise else item.enterprise_id
        payloads.append(payload)
    return api_response(data={"items": payloads, "page": page, "page_size": page_size, "total": total})


def _normalize_public_verify_code(code: str) -> str:
    normalized = unquote(code).strip()
    if normalized.startswith("{"):
        try:
            payload = json.loads(normalized)
            normalized = str(payload.get("battery_id") or payload.get("code") or payload.get("certificate_hash") or normalized).strip()
        except (TypeError, ValueError):
            pass
    if normalized.lower().startswith("carbonchain|"):
        parts = normalized.split("|", 2)
        normalized = parts[1].strip() if len(parts) > 1 else normalized
    if "://" in normalized or normalized.startswith(("/", "#")):
        parsed = urlsplit(normalized)
        fragment = parsed.fragment
        marker = "/verify/"
        if marker in fragment:
            normalized = fragment.split(marker, 1)[1].split("?", 1)[0]
        elif marker in parsed.path:
            normalized = parsed.path.split(marker, 1)[1].split("/", 1)[0]
        else:
            normalized = parse_qs(parsed.query).get("code", [normalized])[0]
        normalized = unquote(normalized).strip()
    if normalized.startswith("CERT-"):
        normalized = normalized[5:]
    if not normalized or len(normalized) > 1024 or any(ord(char) < 32 for char in normalized):
        raise HTTPException(400, "验真码格式无效")
    return normalized


def _utc_timestamp(value: datetime | None) -> str:
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _timestamp_matches(value: datetime | None, claim: object) -> bool:
    """Compare timestamps at the precision committed by the signed payload."""
    try:
        expected = datetime.fromisoformat(str(claim).replace("Z", "+00:00"))
        if expected.tzinfo is None:
            expected = expected.replace(tzinfo=timezone.utc)
        actual = value if value and value.tzinfo else (value.replace(tzinfo=timezone.utc) if value else None)
        return bool(actual and int(actual.astimezone(timezone.utc).timestamp()) ==
                    int(expected.astimezone(timezone.utc).timestamp()))
    except (TypeError, ValueError):
        return False


def _confirmed_public_anchor(db: Session, battery_id: str, operation_type: str) -> dict | None:
    """Read the confirmed V4 anchor for one public Evidence operation."""
    packages = (db.query(EvidencePackage)
                .join(EvidenceSeries, EvidenceSeries.series_id == EvidencePackage.series_id)
                .filter(
                    EvidenceSeries.subject_type == "battery",
                    EvidenceSeries.subject_id == battery_id,
                    EvidenceSeries.operation_type == operation_type,
                    EvidencePackage.status == "FINALIZED",
                )
                .order_by(desc(EvidencePackage.created_at))
                .all())
    for package in packages:
        chain = _evidence_chain_payload(db, package)
        if chain["status"] == "CONFIRMED":
            return chain
    return None


@app.get("/api/public/verify/{code}")
def public_verify(code: str, db: Session = Depends(get_db)):
    normalized = _normalize_public_verify_code(code)
    certificate = db.query(CertificateRequest).filter(or_(
        CertificateRequest.certificate_serial == normalized,
        CertificateRequest.battery_id == normalized,
        CertificateRequest.certificate_hash == normalized,
    )).order_by(desc(CertificateRequest.created_at)).first()
    battery = db.query(Battery).filter(Battery.battery_id == normalized).first()
    if not battery and certificate:
        battery = db.query(Battery).filter(Battery.battery_id == certificate.battery_id).first()
    if not battery:
        raise HTTPException(404, "未找到对应的电池碳护照")
    if not certificate:
        certificate = db.query(CertificateRequest).filter(
            CertificateRequest.battery_id == battery.battery_id
        ).order_by(desc(CertificateRequest.created_at)).first()
    if not certificate:
        raise HTTPException(404, "该护照尚未签发证书")
    signed_certificate = db.query(CertificateVersion).filter_by(
        passport_id=certificate.battery_id
    ).order_by(desc(CertificateVersion.revision)).first()
    if not signed_certificate:
        raise HTTPException(409, "证书缺少非对称签名版本，已拒绝验真")
    signed_operation = db.get(SignedBusinessOperation, signed_certificate.chain_operation_id)
    issuer = db.query(Organization).filter_by(
        code=signed_certificate.issuer_organization_id
    ).first()
    issuer_ids = [signed_certificate.issuer_organization_id]
    if issuer is not None and issuer.id != signed_certificate.issuer_organization_id:
        issuer_ids.insert(0, issuer.id)
    signing_key = db.query(OrganizationSigningKey).filter(
        OrganizationSigningKey.organization_id.in_(issuer_ids),
        OrganizationSigningKey.key_id == signed_certificate.issuer_key_id,
    ).first()
    if not signed_operation or not signing_key or not BUSINESS_SIGNING_CONTRACT_ADDRESS:
        raise HTTPException(409, "证书签发证据不完整，已拒绝验真")
    try:
        typed = certificate_typed_data(
            chain_id=BUSINESS_SIGNING_CHAIN_ID, contract_address=BUSINESS_SIGNING_CONTRACT_ADDRESS,
            payload=signed_operation.payload_json,
        )
        recovered = recover_typed_data(typed, signed_certificate.signature)
        signature_valid = (
            recovered.lower() == signing_key.address.lower()
            and signed_operation.signature == signed_certificate.signature
            and signed_operation.payload_digest == signed_certificate.claims_digest
        )
    except (ValueError, TypeError):
        typed = None
        signature_valid = False
    signed_claims = signed_certificate.claims_json
    claims_digest_valid = sha256_digest(signed_claims) == signed_certificate.claims_digest
    try:
        carbon_claims_match = (
            Decimal(str(battery.total_carbon_kg or 0))
            == Decimal(str(signed_claims.get("total_carbon_kgco2e", "NaN")))
            and Decimal(str(battery.carbon_per_kwh or 0))
            == Decimal(str(signed_claims.get("carbon_intensity_kgco2e_per_kwh", "NaN")))
        )
    except (InvalidOperation, TypeError, ValueError):
        carbon_claims_match = False
    certificate_match = bool(
        signature_valid
        and claims_digest_valid
        and carbon_claims_match
        and signed_certificate.passport_id == certificate.battery_id
        and signed_certificate.pdf_sha256 == certificate.certificate_hash
        and signed_claims.get("certificate_serial") == certificate.certificate_serial
        and signed_claims.get("passport_id") == certificate.battery_id
        and signed_claims.get("green_grade") == (certificate.battery_data or {}).get("green_grade")
        and _timestamp_matches(certificate.issue_date, signed_claims.get("issued_at"))
        and _timestamp_matches(certificate.expiry_date, signed_claims.get("valid_until"))
    )
    if not certificate_match:
        raise HTTPException(409, "监管签名与证书台账不一致，已拒绝验真")
    file_integrity = "unavailable"
    if certificate and certificate.certificate_path and os.path.isfile(certificate.certificate_path):
        actual_hash = hashlib.sha256(Path(certificate.certificate_path).read_bytes()).hexdigest()
        file_integrity = (
            "verified"
            if certificate.certificate_hash and secrets.compare_digest(actual_hash, certificate.certificate_hash)
            else "mismatch"
        )

    enterprise_id = _battery_owner_id(battery)
    enterprise = db.query(User).filter(User.enterprise_id == enterprise_id, User.role == "enterprise").first()
    factory = db.get(Factory, battery.factory_id) if battery.factory_id else None
    line = db.get(ProductionLine, battery.production_line_id) if battery.production_line_id else None
    batch = db.get(ProductionBatch, battery.batch_id) if battery.batch_id else None
    methodology = db.get(MethodologyVersion, battery.methodology_version) if battery.methodology_version else None
    blocks = db.query(CarbonBlock).filter(CarbonBlock.battery_id == battery.battery_id).order_by(CarbonBlock.stage_order).all()
    stage_records = db.query(SupplyChainRecord).filter(
        SupplyChainRecord.battery_id == battery.battery_id,
        SupplyChainRecord.status == "approved",
    ).order_by(SupplyChainRecord.stage_order).all()
    supplier = db.get(Supplier, batch.supplier_id) if batch and batch.supplier_id else None
    if supplier is None:
        material_record = next((record for record in stage_records if record.stage == "MATERIAL_SUPPLY"), None)
        if material_record:
            supplier = db.query(Supplier).filter_by(enterprise_id=material_record.enterprise_id).first()
    anchor = _confirmed_public_anchor(db, battery.battery_id, "carbon.calculation")
    certificate_anchor = _confirmed_public_anchor(db, battery.battery_id, "certificate.projection")
    grade = _grade(battery.carbon_per_kwh or 0)
    cert_status = certificate.status if certificate else "not_issued"
    if (certificate and cert_status == "approved" and certificate.expiry_date
            and certificate.expiry_date.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc)):
        cert_status = "expired"
    if file_integrity == "mismatch":
        cert_status = "integrity_failed"
    conformity = (certificate.battery_data or {}).get("rule_conformity") if certificate else None
    conformity = conformity or rule_conformity(certificate.battery_data if certificate else {})
    compliance = "compliant" if conformity["is_conforming"] and cert_status == "approved" else "non_compliant"
    stage_labels = {
        "GENESIS": "电芯制造",
        "SUMMARY": "电芯制造",
        "CELL_MANUFACTURING": "电芯制造",
        "RAW_MATERIAL": "原材料",
        "PACK_ASSEMBLY": "电池组装",
        "TRANSPORT": "运输配送",
        "USE": "使用维护",
        "SECOND_LIFE": "梯次利用",
        "RECYCLING": "回收再生",
    }
    recorded_stages = list(dict.fromkeys(
        [role_definition("battery_manufacturer")["stage_label"] if block.stage in ("GENESIS", "SUMMARY", "CELL_MANUFACTURING") else stage_labels.get(block.stage, block.stage) for block in blocks]
        + [_stage_record_payload(record)["stage_label"] for record in stage_records]
    ))
    integrity_roles = (
        "material_supplier", "battery_manufacturer", "logistics_provider", "operating_enterprise",
    )
    integrity_stage_labels = [role_definition(role)["stage_label"] for role in integrity_roles]
    integrity_recorded_codes = {record.stage for record in stage_records}
    integrity_recorded_stages = [
        role_definition(role)["stage_label"] for role in integrity_roles
        if role_definition(role)["stage"] in integrity_recorded_codes
    ]
    integrity_missing_stages = [
        role_definition(role)["stage_label"] for role in integrity_roles
        if role_definition(role)["stage"] not in integrity_recorded_codes
    ]
    return api_response(data={
        "verification_status": cert_status,
        "compliance": compliance,
        "battery_id": battery.battery_id,
        "manufacturer": enterprise.enterprise_name if enterprise else enterprise_id,
        "battery_model": battery.battery_type,
        "rated_capacity_kwh": battery.capacity_kwh,
        "production_date": battery.production_date.isoformat() if battery.production_date else None,
        "declaration_date": certificate.created_at.isoformat() if certificate and certificate.created_at else None,
        "issue_date": certificate.issue_date.isoformat() if certificate and certificate.issue_date else None,
        "expiry_date": certificate.expiry_date.isoformat() if certificate and certificate.expiry_date else None,
        "certificate_id": battery.certificate_id,
        "certificate_hash": certificate.certificate_hash if certificate else None,
        "certificate_serial": certificate.certificate_serial if certificate else None,
        "certificate_identifier_kind": identifier_kind(certificate.certificate_serial) if certificate else None,
        "authenticity": {
            "protocol": signed_certificate.protocol,
            "signature_valid": signature_valid,
            "certificate_match": certificate_match,
            "file_integrity": file_integrity,
            "onchain_certificate_match": bool(certificate_anchor),
            "certificate_version_id": signed_certificate.certificate_version_id if signed_certificate else None,
            "issuer_organization_id": signed_certificate.issuer_organization_id if signed_certificate else None,
            "signer_key_id": signed_certificate.issuer_key_id if signed_certificate else None,
            "signer_address": signing_key.address if signing_key else None,
            "claims_digest": signed_certificate.claims_digest if signed_certificate else None,
            "contract_address": BUSINESS_SIGNING_CONTRACT_ADDRESS,
            "trust_level": (
                "signed_and_onchain"
                if signature_valid and file_integrity == "verified" and certificate_anchor
                else "signed_offchain"
                if signature_valid and file_integrity == "verified"
                else "failed"
            ),
        },
        "verification_material": {
            "typed_data": typed_data_for_json(typed),
            "signature": signed_certificate.signature,
            "expected_signer": signing_key.address,
            "key_status": signing_key.status,
        },
        "green_grade": grade,
        "carbon_footprint": {
            "total_carbon_kgco2e": signed_claims["total_carbon_kgco2e"],
            "carbon_intensity_kgco2e_per_kwh": signed_claims["carbon_intensity_kgco2e_per_kwh"],
            "source": "regulator_signed_certificate_claims",
        },
        "trace": {
            "record_count": len(stage_records) if stage_records else len(blocks),
            "stages": recorded_stages,
            "integrity_window": {
                "scope": "materials_to_operation",
                "required_stages": integrity_stage_labels,
                "recorded_stages": integrity_recorded_stages,
                "missing_stages": integrity_missing_stages,
                "complete": not integrity_missing_stages,
            },
            "integrity": (
                "complete"
                if not integrity_missing_stages and blocks and all(block.chain_valid for block in blocks)
                else "incomplete"
            ),
            "onchain": bool(anchor),
            "transaction_hash": anchor["transactionHash"] if anchor else None,
            "block_number": anchor["blockNumber"] if anchor else None,
            "reconciled": bool(anchor and anchor["observedAt"]),
            "participants": [{
                "stage": _stage_record_payload(record)["stage_label"],
                "organization_name": record.organization_name,
                "grade": record.grade,
                "compliance": "compliant" if record.compliant else "non_compliant",
                "status": record.status,
            } for record in stage_records],
        },
        "manufacturing": {
            "simulation": True,
            "factory": factory.name if factory else None,
            "factory_location": factory.location if factory else None,
            "production_line": line.name if line else None,
            "batch_id": batch.batch_id if batch else None,
            "supplier": supplier.name if supplier else None,
        },
        "methodology": {
            "version": methodology.version if methodology else battery.methodology_version,
            "name": methodology.name if methodology else "动力电池产品碳足迹核算方法",
            "standard": methodology.standard if methodology else "ISO 14067",
            "boundary": methodology.boundary if methodology else "cradle-to-gate",
            "factor_version": methodology.factor_version if methodology else "EF-CN-2026.1",
        },
        "verified_at": datetime.now(timezone.utc).isoformat(),
    })


@app.get("/api/enterprise/manufacturing/context")
def enterprise_manufacturing_context(
    user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db)
):
    return api_response(data=manufacturing_context(db, user.enterprise_id))


@app.post("/api/enterprise/ai/analyze/{battery_id}")
def enterprise_ai_analyze(
    battery_id: str, user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db)
):
    battery = db.query(Battery).filter_by(battery_id=battery_id).first()
    if not battery:
        raise HTTPException(404, "电池不存在")
    if _battery_owner_id(battery) != user.enterprise_id:
        raise HTTPException(403, "无权分析其他企业的电池")
    run = analyze_battery(db, battery, user.enterprise_id)
    _add_audit(db, user.id, "ai_carbon_analysis", battery_id, run.id)
    db.commit()
    return api_response(data=analysis_payload(run), message="可解释控碳分析已完成")


@app.get("/api/enterprise/ai/latest/{battery_id}")
def enterprise_ai_latest(
    battery_id: str, user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db)
):
    battery = db.query(Battery).filter_by(battery_id=battery_id).first()
    if not battery or _battery_owner_id(battery) != user.enterprise_id:
        raise HTTPException(403, "无权查看其他企业的分析")
    run = db.query(AIAnalysisRun).filter_by(battery_id=battery_id).order_by(
        desc(AIAnalysisRun.created_at)
    ).first()
    if not run:
        raise HTTPException(404, "尚未生成控碳分析")
    return api_response(data=analysis_payload(run))


@app.get("/api/regulator/consortium/organizations")
def consortium_organizations(
    user: User = Depends(require_role("regulator")), db: Session = Depends(get_db)
):
    organizations = db.query(ConsortiumOrganization).all()
    nodes = db.query(ConsortiumNode).all()
    return api_response(data={
        "deployment_mode": "single-host-logical-organizations",
        "physical_distribution_ready": False,
        "organizations": [{"organization_id": item.organization_id, "name": item.name,
                           "type": item.organization_type, "status": item.status}
                          for item in organizations],
        "nodes": [{"node_id": item.node_id, "organization_id": item.organization_id,
                   "role": item.role, "endpoint": item.endpoint, "status": item.status}
                  for item in nodes],
    })

@app.get("/api/factors")
def get_factors(db: Session = Depends(get_db)):
    # Public consumers receive only factors explicitly published for external use.
    factors = db.query(EmissionFactor).filter(EmissionFactor.is_public == True).order_by(
        EmissionFactor.material
    ).all()
    return api_response(data=[{
        "material": factor.material,
        "factor": factor.factor,
        "unit": factor.unit,
        "source": factor.source,
    } for factor in factors])

@app.get("/api/chain/{battery_id}")
def chain_get(battery_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    battery = db.query(Battery).filter(Battery.battery_id == battery_id).first()
    if not battery:
        raise HTTPException(404, "电池不存在")
    if user.role == "enterprise" and not _user_participates_in_battery(user, battery):
        raise HTTPException(403, "无权查看其他企业的碳数据留痕")
    blocks = db.query(CarbonBlock).filter(CarbonBlock.battery_id==battery_id).order_by(CarbonBlock.stage_order).all()
    packages = db.query(EvidencePackage).join(EvidenceSeries).filter(
        EvidenceSeries.subject_type == "battery", EvidenceSeries.subject_id == battery_id,
    ).order_by(desc(EvidencePackage.created_at)).all()
    evidence = [{"package_id": package.package_id, "status": package.status,
                 "chain": _evidence_chain_payload(db, package)} for package in packages]
    anchors = [item for item in evidence if item["chain"]["status"] == "CONFIRMED"]
    mode = "none"
    if blocks:
        mode = "legacy-summary" if len(blocks) == 1 and blocks[0].stage == "SUMMARY" else "hash-chain"
    return api_response(data={
        "battery_id": battery_id,
        "mode": mode,
        "integrity": "recorded" if blocks and all(block.chain_valid for block in blocks) else "unavailable",
        "onchain": bool(anchors),
        "evidence": evidence,
        "transactions": [{
            "anchor_type": "V4",
            "version": 1,
            "package_id": anchor["package_id"],
            "tx_hash": anchor["chain"]["transactionHash"],
            "block_number": anchor["chain"]["blockNumber"],
            "status": anchor["chain"]["status"],
            "confirmed_at": anchor["chain"]["confirmedAt"],
            "reconciled": bool(anchor["chain"]["observedAt"]),
        } for anchor in anchors],
        "blocks": [{
            "stage": b.stage,
            "block_hash": b.block_hash,
            **({"carbon_data": b.carbon_data} if user.role == "enterprise" and b.enterprise_id == user.enterprise_id else {}),
            "created_at": b.created_at.isoformat() if b.created_at else None,
        } for b in blocks],
    })


@app.get("/api/trust/{battery_id}")
def battery_trust_view(battery_id: str, user: User = Depends(get_current_user),
                       db: Session = Depends(get_db)):
    battery = db.query(Battery).filter_by(battery_id=battery_id).first()
    if not battery:
        raise HTTPException(404, "电池不存在")
    if user.role == "enterprise" and not _user_participates_in_battery(user, battery):
        raise HTTPException(403, "无权查看其他企业的电池数据")
    owner = user.role == "enterprise" and user.enterprise_id == _battery_owner_id(battery)
    return api_response(data={
        "battery": _battery_payload(battery) if owner else _battery_governance_payload(battery, db),
        "workflow": _passport_workflow_payload(db, battery),
        "trust": chain_get(battery_id, user, db)["data"],
    })

@app.post("/api/zkp/generate")
def zkp_generate(
    battery_id: str = Query(...),
    user: User = Depends(require_role("enterprise")), db: Session = Depends(get_db)
):
    battery = db.query(Battery).filter(Battery.battery_id == battery_id).first()
    if not battery:
        raise HTTPException(404, "电池不存在")
    enterprise_id = _battery_owner_id(battery)
    if user.enterprise_id != enterprise_id:
        raise HTTPException(403, "无权为其他企业的电池生成证明")

    package = _canonical_carbon_evidence_package(db, battery_id)
    if not package:
        raise HTTPException(409, "请先完成已确认的 Carbon Evidence")
    proof = generate_carbon_intensity_lte25_proof(db, package.package_id)
    verified = proof.get("result") == "VALID_COMPLIANT"
    _add_audit(db, user.id, "compliance_proof_generate", battery_id,
               f"固定 CC-ZK-CARBON-INTENSITY-LTE-25-v1 证明生成, verified={verified}")
    db.commit()
    return api_response(
        success=verified,
        data={"battery_id": battery_id, "predicate": "CC-ZK-CARBON-INTENSITY-LTE-25-v1",
              "threshold": 25, "verified": verified, "proof_mode": "frozen_groth16",
              "commitment": proof.get("commitment")},
        message="合规证明已生成并记录" if verified else "碳强度超过阈值，未生成合规证明",
    )


@app.get("/api/zkp/{battery_id}/latest")
def zkp_latest(battery_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    battery = db.query(Battery).filter_by(battery_id=battery_id).first()
    if not battery:
        raise HTTPException(404, "电池不存在")
    enterprise_id = _battery_owner_id(battery)
    if user.role == "enterprise" and user.enterprise_id != enterprise_id:
        raise HTTPException(403, "无权查看其他企业的证明")
    record = db.query(ZkpProof).filter(ZkpProof.battery_id == battery_id).order_by(desc(ZkpProof.created_at)).first()
    if not record:
        raise HTTPException(404, "尚未生成合规证明")
    return api_response(data={"battery_id": battery_id, "threshold": 25,
                              "verified": record.verified, "commitment": record.commitment_hex,
                              "proof_mode": "frozen_groth16",
                              "created_at": record.created_at.isoformat() if record.created_at else None})


def _grade(carbon_per_kwh: float) -> str:
    if carbon_per_kwh <= 0: return "N/A"
    if carbon_per_kwh <= 55: return "A+"
    if carbon_per_kwh <= 70: return "A"
    if carbon_per_kwh <= 85: return "B"
    if carbon_per_kwh <= 110: return "C"
    return "D"

def _add_audit(db, user_id, action, target, detail):
    db.add(AuditLog(user_id=user_id, action=action, target=target, detail=detail))


# Prefer the locally built v2 application; production can override this path.
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_V2_DIST = os.path.join(_PROJECT_ROOT, "frontend", "dist")
FRONTEND_DIR = os.getenv(
    "CARBONCHAIN_FRONTEND_DIR",
    _V2_DIST if os.path.isdir(_V2_DIST) else os.path.join(_PROJECT_ROOT, "frontend"),
)
app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")
_ASSETS_DIR = os.path.join(FRONTEND_DIR, "assets")
if os.path.isdir(_ASSETS_DIR):
    app.mount("/assets", StaticFiles(directory=_ASSETS_DIR), name="assets")

@app.get("/")
@app.get("/{filename}.html")
def serve_html(filename: str = "index"):
    path = os.path.join(FRONTEND_DIR, f"{filename}.html")
    if not os.path.exists(path):
        raise HTTPException(404, "页面不存在")
    return FileResponse(path)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host=HOST, port=PORT, reload=DEBUG, log_level=LOG_LEVEL.lower())
