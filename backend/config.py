"""CarbonChain 全局配置"""
import os


def _secret(name: str, default: str = "") -> str:
    direct = os.getenv(name, "")
    if direct:
        return direct
    path = os.getenv(f"{name}_FILE", "")
    if path and os.path.isfile(path):
        with open(path, encoding="utf-8") as source:
            return source.read().strip()
    return default

APP_NAME = "CarbonChain"
APP_VERSION = "2.0"
DEMO_REGULATOR_AUTH_BYPASS = os.getenv(
    "CARBONCHAIN_DEMO_REGULATOR_AUTH_BYPASS", "false"
).lower() in {"1", "true", "yes", "on"}
APP_DESCRIPTION = "动力电池全生命周期碳数据可信共享与溯源平台"

ENVIRONMENT = os.getenv("CARBONCHAIN_ENV", "development").lower()
IS_PRODUCTION = ENVIRONMENT == "production"
IS_MIGRATION = ENVIRONMENT == "migration"

if IS_PRODUCTION and DEMO_REGULATOR_AUTH_BYPASS:
    raise RuntimeError(
        "CARBONCHAIN_DEMO_REGULATOR_AUTH_BYPASS must be false in production"
    )

DB_PATH = os.getenv(
    "CARBONCHAIN_DB_PATH", os.path.join(os.path.dirname(__file__), "carbonchain.db")
)
DATABASE_URL = os.getenv("CARBONCHAIN_DATABASE_URL", f"sqlite:///{DB_PATH}")
CERTIFICATE_DIR = os.getenv(
    "CARBONCHAIN_CERTIFICATE_DIR", os.path.join(os.path.dirname(__file__), "certificates")
)

HOST = "0.0.0.0"
PORT = 8000
DEBUG = os.getenv("CARBONCHAIN_DEBUG", "false").lower() == "true"

JWT_SECRET = _secret("CARBONCHAIN_JWT_SECRET")
if not JWT_SECRET:
    if IS_PRODUCTION and not IS_MIGRATION:
        raise RuntimeError("CARBONCHAIN_JWT_SECRET is required in production")
    JWT_SECRET = "carbonchain-local-development-secret-change-me"
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(os.getenv("CARBONCHAIN_JWT_EXPIRE_MINUTES", "120"))
JWT_ISSUER = os.getenv("CARBONCHAIN_JWT_ISSUER", "carbonchain-api")
JWT_AUDIENCE = os.getenv("CARBONCHAIN_JWT_AUDIENCE", "carbonchain-web")
SESSION_COOKIE_NAME = "carbonchain_session"
CSRF_COOKIE_NAME = "carbonchain_csrf"
COOKIE_SECURE = os.getenv("CARBONCHAIN_COOKIE_SECURE", "false").lower() == "true"
ENABLE_DOCS = os.getenv("CARBONCHAIN_ENABLE_DOCS", "false" if IS_PRODUCTION else "true").lower() == "true"

PAGE_SIZE_DEFAULT = 20
PAGE_SIZE_MAX = 100
DASHBOARD_REFRESH_SECONDS = max(
    1, int(os.getenv("CARBONCHAIN_DASHBOARD_REFRESH_SECONDS", "2"))
)

LOG_LEVEL = "DEBUG" if DEBUG else "INFO"
LOG_FORMAT = "%(asctime)s | %(levelname)-7s | %(name)s | %(message)s"

CARBON_ROUNDING = 2                    # 核算结果精度
ZKP_THRESHOLD_DEFAULT_KG = 100.0       # 默认ZKP阈值

CORS_ORIGINS = [origin.strip() for origin in os.getenv(
    "CARBONCHAIN_CORS_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173"
).split(",") if origin.strip()]
TRUSTED_HOSTS = [host.strip() for host in os.getenv(
    "CARBONCHAIN_TRUSTED_HOSTS", "127.0.0.1,localhost,testserver"
).split(",") if host.strip()]

CHAIN_ENABLED = os.getenv("CARBONCHAIN_CHAIN_ENABLED", "false").lower() == "true"
CHAIN_NETWORK_NAME = os.getenv("CARBONCHAIN_CHAIN_NETWORK", "carbonchain-qbft")
CHAIN_RPC_URL = os.getenv("CARBONCHAIN_CHAIN_RPC_URL", "http://validator-regulator:8545")
CHAIN_EXPECTED_ID = int(os.getenv("CARBONCHAIN_CHAIN_ID", "20261012"))
REGULATOR_ORGANIZATION_ID = os.getenv("CARBONCHAIN_REGULATOR_ORGANIZATION_ID", "ORG-REGULATOR")

# Frozen EvidenceAttestation domain. Production callers configure the final
# V4 deployment explicitly.
EVIDENCE_SIGNING_CHAIN_ID = int(os.getenv("CARBONCHAIN_EVIDENCE_SIGNING_CHAIN_ID", "20261012")) or None
EVIDENCE_SIGNING_VERIFYING_CONTRACT = os.getenv(
    "CARBONCHAIN_EVIDENCE_SIGNING_VERIFYING_CONTRACT",
    "0x83421baDcCBb17C20c9A115151C3dda7D153B03d",
) or None
SIGNER_ORGANIZATION_ID = os.getenv("SIGNER_ORGANIZATION_ID", "") or None

CHAIN_V4_INTENT_CREATION_ENABLED = os.getenv(
    "CARBONCHAIN_CHAIN_V4_INTENT_CREATION_ENABLED", "false"
).lower() in {"1", "true", "yes", "on"}
CHAIN_V4_TARGET_CHAIN_ID = int(os.getenv("CARBONCHAIN_CHAIN_V4_TARGET_CHAIN_ID", "0")) or None
CHAIN_V4_TARGET_CONTRACT_ADDRESS = os.getenv(
    "CARBONCHAIN_CHAIN_V4_TARGET_CONTRACT_ADDRESS", ""
) or None

# Business and certificate attestations retain their frozen typed-data fields,
# but use the final V4 deployment identity as their domain.
BUSINESS_SIGNING_CHAIN_ID = CHAIN_V4_TARGET_CHAIN_ID or EVIDENCE_SIGNING_CHAIN_ID
BUSINESS_SIGNING_CONTRACT_ADDRESS = (
    CHAIN_V4_TARGET_CONTRACT_ADDRESS or EVIDENCE_SIGNING_VERIFYING_CONTRACT
)

# P4-D delivery is an explicitly separate runtime.  These settings are not
# consumed by the public API process unless a relayer worker is started.
CHAIN_V4_NETWORK_ID = os.getenv("CARBONCHAIN_CHAIN_V4_NETWORK_ID", "") or None
CHAIN_V4_DEPLOYMENT_ID = os.getenv("CARBONCHAIN_CHAIN_V4_DEPLOYMENT_ID", "") or None
CHAIN_V4_RELAYER_RPC_URLS = tuple(
    value.strip() for value in os.getenv("CARBONCHAIN_CHAIN_V4_RELAYER_RPC_URLS", "").split(",")
    if value.strip()
)
CHAIN_V4_RELAYER_KEY_FILE = os.getenv("CARBONCHAIN_CHAIN_V4_RELAYER_KEY_FILE", "") or None
CHAIN_V4_RELAYER_GAS_LIMIT = int(os.getenv("CARBONCHAIN_CHAIN_V4_RELAYER_GAS_LIMIT", "250000"))
CHAIN_V4_RELAYER_LEASE_SECONDS = int(os.getenv("CARBONCHAIN_CHAIN_V4_RELAYER_LEASE_SECONDS", "120"))
CHAIN_V4_RELAYER_POLL_SECONDS = float(os.getenv("CARBONCHAIN_CHAIN_V4_RELAYER_POLL_SECONDS", "2"))
CHAIN_V4_GENESIS_HASH = os.getenv("CARBONCHAIN_CHAIN_V4_GENESIS_HASH", "") or None
CHAIN_V4_VALIDATOR_ADDRESSES = tuple(
    value.strip().lower() for value in os.getenv("CARBONCHAIN_CHAIN_V4_VALIDATOR_ADDRESSES", "").split(",")
    if value.strip()
)
CHAIN_V4_RUNTIME_KECCAK = os.getenv("CARBONCHAIN_CHAIN_V4_RUNTIME_KECCAK", "") or None
CHAIN_V4_ABI_PATH = os.getenv(
    "CARBONCHAIN_CHAIN_V4_ABI_PATH",
    os.path.join(os.path.dirname(__file__), "..", "contracts", "build", "v4", "CarbonPassportRegistryV4.abi.json"),
)

SIGNING_SERVICE_URL = os.getenv("CARBONCHAIN_SIGNING_SERVICE_URL", "http://127.0.0.1:8011")
SIGNING_SERVICE_TOKEN = _secret("CARBONCHAIN_SIGNING_SERVICE_TOKEN")
SIGNING_POLICY_PATH = os.getenv("CARBONCHAIN_SIGNING_POLICY", "")
SIGNING_SERVICE_HOST = os.getenv("CARBONCHAIN_SIGNING_SERVICE_HOST", "127.0.0.1")
SIGNING_SERVICE_PORT = int(os.getenv("CARBONCHAIN_SIGNING_SERVICE_PORT", "8011"))
ZK_BINDING_POLICY_DIGEST = os.getenv("CARBONCHAIN_ZK_BINDING_POLICY_DIGEST", "") or None
ZK_BINDING_CHAIN_ID = int(os.getenv("CARBONCHAIN_ZK_BINDING_CHAIN_ID", "0")) or None
ZK_BINDING_VERIFIER = os.getenv("CARBONCHAIN_ZK_BINDING_VERIFIER", "") or None
ZK_RUNTIME_KECCAK = os.getenv("CARBONCHAIN_ZK_RUNTIME_KECCAK", "") or None

# Production EvidenceAttestation routing is explicit per consortium organization. A
# missing URL/token fails closed when the route is used; no client can select either.
SIGNER_ROUTE_CODES = (
    "ORG-REGULATOR", "ORG-SUPPLIER", "ORG-MANUFACTURER", "ORG-LOGISTICS",
    "ORG-OPERATOR", "ORG-SECOND-LIFE", "ORG-RECYCLER",
)
SIGNER_ROUTE_SUFFIXES = {
    code: code.replace("-", "_") for code in SIGNER_ROUTE_CODES
}
SIGNER_ROUTE_CONFIG = {
    code: (
        os.getenv(f"CARBONCHAIN_SIGNER_URL_{SIGNER_ROUTE_SUFFIXES[code]}", ""),
        _secret(f"CARBONCHAIN_SIGNER_TOKEN_{SIGNER_ROUTE_SUFFIXES[code]}"),
    ) for code in SIGNER_ROUTE_CODES
}

EVIDENCE_ATTESTATION_TTL_SECONDS = int(os.getenv(
    "CARBONCHAIN_EVIDENCE_ATTESTATION_TTL_SECONDS", "300"))
if not 1 <= EVIDENCE_ATTESTATION_TTL_SECONDS <= 86400:
    raise RuntimeError("CARBONCHAIN_EVIDENCE_ATTESTATION_TTL_SECONDS must be between 1 and 86400")

MFA_ENCRYPTION_KEY = _secret("CARBONCHAIN_MFA_ENCRYPTION_KEY")
METRICS_TOKEN = _secret("CARBONCHAIN_METRICS_TOKEN")
PUBLIC_BASE_URL = os.getenv("CARBONCHAIN_PUBLIC_BASE_URL", "http://127.0.0.1/")
