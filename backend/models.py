"""数据模型定义"""
from sqlalchemy import Column, Integer, String, Float, Text, DateTime, Boolean, JSON, UniqueConstraint, ForeignKey, LargeBinary, Numeric, CheckConstraint
from sqlalchemy.sql import func
from sqlalchemy.orm import synonym
from database import Base


class Enterprise(Base):
    """企业/参与方"""
    __tablename__ = "enterprises"

    id = Column(Integer, primary_key=True, autoincrement=True)
    enterprise_id = Column(String(64), unique=True, index=True)
    name = Column(String(128), nullable=False)
    region = Column(String(64), nullable=False, default="华东地区")
    province = Column(String(32), nullable=False, default="江苏省")
    city = Column(String(32), nullable=False, default="常州市")
    district = Column(String(32), nullable=False, default="新北区")
    street = Column(String(128), nullable=False, default="示范产业园")
    stage = Column(String(32), nullable=False)
    supply_chain_role = Column(String(32), nullable=False, default="battery_manufacturer", index=True)
    verified = Column(Boolean, default=False)
    longitude = Column(Float)
    latitude = Column(Float)
    province_code = Column(String(12), index=True)
    city_code = Column(String(12), index=True)
    district_code = Column(String(12), index=True)
    data_quality = Column(String(24), nullable=False, default="demonstration")
    source_type = Column(String(32), nullable=False, default="registration")
    verification_level = Column(String(24), nullable=False, default="unverified")
    certificate_template_key = Column(String(64), nullable=False, default="carbonchain-standard-cn")
    certificate_template_version = Column(String(24), nullable=False, default="CN-2026.1")
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), index=True)
    created_at = Column(DateTime, server_default=func.now())


class Battery(Base):
    """电池信息"""
    __tablename__ = "batteries"

    id = Column(Integer, primary_key=True, autoincrement=True)
    battery_id = Column(String(64), unique=True, index=True)
    passport_owner_enterprise_id = Column(String(64), index=True)
    battery_type = Column(String(32))
    capacity_kwh = Column(Numeric(38, 12), default=0)      # 额定容量 kWh
    weight_kg = Column(Numeric(38, 12), default=0)         # 电池重量 kg
    total_carbon_kg = Column(Numeric(38, 12), default=0)   # 全生命周期总碳排放
    carbon_per_kwh = Column(Numeric(38, 12), default=0)    # 单位碳强度 kgCO2eq/kWh
    zkp_verified = Column(Boolean, default=False)
    certificate_id = Column(String(128))
    valid_years = Column(Integer, default=6)     # 证书有效期年数
    batch_id = Column(String(64), index=True)
    factory_id = Column(String(64), index=True)
    production_line_id = Column(String(64), index=True)
    production_date = Column(DateTime)
    methodology_version = Column(String(32), default="CCF-2026.1")
    data_quality = Column(String(24), nullable=False, default="demonstration")
    source_type = Column(String(32), nullable=False, default="enterprise_declaration")
    verification_level = Column(String(24), nullable=False, default="offchain_reviewed")
    stage_assignments = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, server_default=func.now())


class CarbonBlock(Base):
    """碳足迹区块 — 链上哈希链的数据库镜像"""
    __tablename__ = "carbon_blocks"

    id = Column(Integer, primary_key=True, autoincrement=True)
    battery_id = Column(String(64), index=True)
    stage = Column(String(32), nullable=False)
    stage_order = Column(Integer, default=0)
    enterprise_id = Column(String(64))
    data_hash = Column(String(128))         # 本阶段碳数据的SHA-256
    prev_block_hash = Column(String(128))   # 前块哈希，形成链
    block_hash = Column(String(128), unique=True)  # 本块完整哈希
    signature_hex = Column(Text)            # ECDSA签名(hex)
    carbon_data = Column(JSON)              # 原始碳数据JSON
    chain_valid = Column(Boolean, default=True)  # 链完整性标记
    timestamp = Column(Integer, default=0)
    created_at = Column(DateTime, server_default=func.now())


class EmissionFactor(Base):
    """碳排放因子库"""
    __tablename__ = "emission_factors"

    id = Column(Integer, primary_key=True, autoincrement=True)
    material = Column(String(64), unique=True)
    factor = Column(Numeric(38, 12), nullable=False)
    unit = Column(String(32))
    source = Column(String(128))
    category = Column(String(32))
    version = Column(String(32), default="EF-CN-2026.1")
    source_title = Column(String(256))
    source_url = Column(Text)
    geography = Column(String(64))
    reference_year = Column(String(16))
    boundary = Column(String(64))
    quality_level = Column(String(32), default="literature")
    license_note = Column(String(256))
    citation = Column(Text)
    is_public = Column(Boolean, nullable=False, default=False)
    updated_at = Column(DateTime, server_default=func.now())


class ZkpProof(Base):
    """零知识证明记录"""
    __tablename__ = "zkp_proofs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    battery_id = Column(String(64), index=True)
    enterprise_id = Column(String(64))
    threshold_kg = Column(Float)
    commitment_hex = Column(String(256))
    proof_data = Column(JSON)
    verified = Column(Boolean, default=False)
    created_at = Column(DateTime, server_default=func.now())




class User(Base):
    """平台用户（企业/监管）"""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    password_hash = Column(String(256), nullable=False)
    role = Column(String(16), nullable=False)
    regulator_scope = Column(String(32), index=True)
    regulator_institution = Column(String(128))
    operator_name = Column(String(128))
    operator_id = Column(String(64), unique=True, index=True)
    is_demo_account = Column(Boolean, nullable=False, default=False)
    supply_chain_role = Column(String(32), nullable=False, default="battery_manufacturer", index=True)
    enterprise_id = Column(String(64), index=True)
    enterprise_name = Column(String(128))
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), index=True)
    region = Column(String(64), nullable=False, default="华东地区")
    province = Column(String(32), nullable=False, default="江苏省")
    city = Column(String(32), nullable=False, default="常州市")
    district = Column(String(32), nullable=False, default="新北区")
    street = Column(String(128), nullable=False, default="示范产业园")
    contact_email = Column(String(128))
    approved = Column(Boolean, default=False)
    active = Column(Boolean, nullable=False, default=True)
    mfa_enabled = Column(Boolean, nullable=False, default=False)
    mfa_secret_encrypted = Column(Text)
    mfa_recovery_hashes = Column(JSON)
    auth_version = Column(Integer, nullable=False, default=1)
    longitude = Column(Float)
    latitude = Column(Float)
    province_code = Column(String(12), index=True)
    city_code = Column(String(12), index=True)
    district_code = Column(String(12), index=True)
    data_quality = Column(String(24), nullable=False, default="self_declared")
    source_type = Column(String(32), nullable=False, default="registration")
    verification_level = Column(String(24), nullable=False, default="unverified")
    created_at = Column(DateTime, server_default=func.now())

class RegulatorSecurityKey(Base):
    """Public half of a regulator signing key; private material never reaches the server."""
    __tablename__ = "regulator_security_keys"

    id = Column(String(36), primary_key=True)
    user_id = Column(Integer, nullable=False, index=True)
    key_name = Column(String(96), nullable=False)
    key_type = Column(String(32), nullable=False, default="simulated_ukey")
    public_key_jwk = Column(JSON, nullable=False)
    fingerprint = Column(String(80), nullable=False, unique=True, index=True)
    active = Column(Boolean, nullable=False, default=True, index=True)
    last_used_at = Column(DateTime)
    created_at = Column(DateTime, server_default=func.now())


class RegulatorSecurityChallenge(Base):
    """One-time server challenge used to prevent replay of regulator-key signatures."""
    __tablename__ = "regulator_security_challenges"

    id = Column(String(36), primary_key=True)
    user_id = Column(Integer, nullable=False, index=True)
    key_id = Column(String(36), nullable=False, index=True)
    operation = Column(String(64), nullable=False, index=True)
    challenge = Column(String(128), nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    used_at = Column(DateTime)
    created_at = Column(DateTime, server_default=func.now())


class CertificateRequest(Base):
    """证书申请记录"""
    __tablename__ = "certificate_requests"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, index=True)
    enterprise_id = Column(String(64), index=True)
    battery_id = Column(String(64), index=True)
    battery_type = Column(String(32))
    battery_data = Column(JSON)
    status = Column(String(16), default="pending")
    reviewer_id = Column(Integer)
    review_comment = Column(Text)
    certificate_path = Column(String(256))
    certificate_hash = Column(String(128))
    certificate_serial = Column(String(96), unique=True, index=True)
    signature_version = Column(String(64))
    certificate_template_key = Column(String(64))
    certificate_template_version = Column(String(24))
    issue_date = Column(DateTime)
    expiry_date = Column(DateTime)
    label_activated_at = Column(DateTime)
    created_at = Column(DateTime, server_default=func.now())
    reviewed_at = Column(DateTime)


class SupplyChainRecord(Base):
    """A stage attestation; raw activity data is visible only to its owner."""
    __tablename__ = "supply_chain_records"
    __table_args__ = (
        UniqueConstraint("battery_id", "stage", "enterprise_id", name="uq_passport_stage_enterprise"),
    )

    id = Column(String(36), primary_key=True)
    battery_id = Column(String(64), nullable=False, index=True)
    stage = Column(String(32), nullable=False, index=True)
    stage_order = Column(Integer, nullable=False)
    enterprise_id = Column(String(64), nullable=False, index=True)
    organization_name = Column(String(128), nullable=False)
    grade = Column(String(8), nullable=False)
    compliant = Column(Boolean, nullable=False)
    data_hash = Column(String(64), nullable=False)
    private_data = Column(JSON, nullable=False, default=dict)
    status = Column(String(16), nullable=False, default="submitted", index=True)
    created_at = Column(DateTime, server_default=func.now())
    reviewed_at = Column(DateTime)


class AuditLog(Base):
    """操作审计日志"""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, index=True)
    action = Column(String(64))
    target = Column(String(128))
    detail = Column(Text)
    ip_address = Column(String(45))
    created_at = Column(DateTime, server_default=func.now())


class ChainNetwork(Base):
    __tablename__ = "chain_networks"
    __table_args__ = (
        CheckConstraint("chain_id > 0", name="ck_chain_network_id_positive"),
        CheckConstraint("consensus = 'QBFT'", name="ck_chain_network_consensus"),
        CheckConstraint("length(genesis_hash) = 32", name="ck_chain_network_genesis_len"),
    )
    id = Column(String(36), primary_key=True)
    network_key = Column(String(64), nullable=False, unique=True)
    chain_id = Column(Numeric(78, 0), nullable=False)
    consensus = Column(String(16), nullable=False)
    genesis_hash = Column(LargeBinary(32), nullable=False)
    status = Column(String(24), nullable=False)
    created_at = Column(DateTime, nullable=False, server_default=func.now())


class ChainContractDeployment(Base):
    __tablename__ = "chain_contract_deployments"
    __table_args__ = (
        CheckConstraint("length(contract_address) = 20", name="ck_chain_deploy_address_len"),
        CheckConstraint("length(deploy_tx_hash) = 32", name="ck_chain_deploy_tx_len"),
        CheckConstraint("length(deploy_block_hash) = 32", name="ck_chain_deploy_block_len"),
        CheckConstraint("length(governance_address) = 20", name="ck_chain_deploy_governance_len"),
        UniqueConstraint("network_id", "contract_name", "contract_version", name="uq_chain_deployment_version"),
    )
    id = Column(String(36), primary_key=True)
    network_id = Column(String(36), ForeignKey("chain_networks.id", ondelete="RESTRICT"), nullable=False)
    contract_name = Column(String(96), nullable=False)
    contract_version = Column(String(32), nullable=False)
    contract_address = Column(LargeBinary(20), nullable=False)
    source_sha256 = Column(LargeBinary(32), nullable=False)
    abi_sha256 = Column(LargeBinary(32), nullable=False)
    creation_bytecode_sha256 = Column(LargeBinary(32), nullable=False)
    runtime_bytecode_sha256 = Column(LargeBinary(32), nullable=False)
    creation_bytecode_keccak256 = Column(LargeBinary(32), nullable=False)
    runtime_bytecode_keccak256 = Column(LargeBinary(32), nullable=False)
    deploy_tx_hash = Column(LargeBinary(32), nullable=False)
    deploy_block_number = Column(Numeric(20, 0), nullable=False)
    deploy_block_hash = Column(LargeBinary(32), nullable=False)
    governance_address = Column(LargeBinary(20), nullable=False)
    status = Column(String(24), nullable=False)
    created_at = Column(DateTime, nullable=False, server_default=func.now())
    retired_at = Column(DateTime)


class ChainAnchorIntent(Base):
    __tablename__ = "chain_anchor_intents"
    __table_args__ = (
        CheckConstraint("length(package_id_hash) = 32", name="ck_anchor_intent_package_hash_len"),
        CheckConstraint("length(manifest_digest) = 32", name="ck_anchor_intent_manifest_len"),
        CheckConstraint("length(attestation_set_digest) = 32", name="ck_anchor_intent_set_len"),
        CheckConstraint("attestation_count BETWEEN 1 AND 4294967295", name="ck_anchor_intent_count"),
        CheckConstraint("evidence_version BETWEEN 1 AND 18446744073709551615", name="ck_anchor_intent_version"),
        CheckConstraint("domain_verifying_contract IS NULL OR length(domain_verifying_contract) = 20", name="ck_anchor_intent_domain_address_len"),
        CheckConstraint("eligibility_status IN ('READY','DOMAIN_INCONSISTENT','TARGET_MISMATCH')", name="ck_anchor_intent_eligibility"),
    )
    id = Column(String(36), primary_key=True)
    package_id = Column(String(36), ForeignKey("evidence_packages.package_id", ondelete="RESTRICT"), nullable=False, unique=True)
    package_id_hash = Column(LargeBinary(32), nullable=False, unique=True)
    manifest_digest = Column(LargeBinary(32), nullable=False)
    attestation_set_digest = Column(LargeBinary(32), nullable=False)
    attestation_count = Column(Numeric(10, 0), nullable=False)
    evidence_version = Column(Numeric(20, 0), nullable=False)
    domain_chain_id = Column(Numeric(78, 0))
    domain_verifying_contract = Column(LargeBinary(20))
    eligibility_status = Column(String(24), nullable=False)
    block_reason_code = Column(String(64))
    created_at = Column(DateTime, nullable=False, server_default=func.now())


class ChainAnchorIntentAttestation(Base):
    __tablename__ = "chain_anchor_intent_attestations"
    __table_args__ = (
        UniqueConstraint("intent_id", "requirement_id", name="uq_anchor_snapshot_requirement"),
        UniqueConstraint("intent_id", "attestation_id", name="uq_anchor_snapshot_attestation"),
        UniqueConstraint("intent_id", "attestation_leaf", name="uq_anchor_snapshot_leaf"),
        CheckConstraint("length(assertion_digest) = 32", name="ck_anchor_snapshot_assertion_len"),
        CheckConstraint("length(signature_hash) = 32", name="ck_anchor_snapshot_signature_len"),
        CheckConstraint("length(attestation_leaf) = 32", name="ck_anchor_snapshot_leaf_len"),
    )
    id = Column(String(36), primary_key=True)
    intent_id = Column(String(36), ForeignKey("chain_anchor_intents.id", ondelete="RESTRICT"), nullable=False)
    requirement_id = Column(String(36), ForeignKey("evidence_attestation_requirements.id", ondelete="RESTRICT"), nullable=False)
    attestation_id = Column(String(36), ForeignKey("evidence_attestations.attestation_id", ondelete="RESTRICT"), nullable=False)
    assertion_digest = Column(LargeBinary(32), nullable=False)
    signature_hash = Column(LargeBinary(32), nullable=False)
    attestation_leaf = Column(LargeBinary(32), nullable=False)
    created_at = Column(DateTime, nullable=False, server_default=func.now())


class ChainOutbox(Base):
    __tablename__ = "chain_outbox"
    __table_args__ = (
        CheckConstraint("operation_type = 'ANCHOR_EVIDENCE_V4'", name="ck_chain_outbox_operation"),
        CheckConstraint("status IN ('PENDING','LEASED','SIGNED','SUBMITTED','CONFIRMED','RETRY_WAIT','MANUAL_REVIEW','CONFLICT')", name="ck_chain_outbox_status"),
        CheckConstraint("attempt_count >= 0", name="ck_chain_outbox_attempts"),
    )
    id = Column(String(36), primary_key=True)
    intent_id = Column(String(36), ForeignKey("chain_anchor_intents.id", ondelete="RESTRICT"), nullable=False, unique=True)
    operation_type = Column(String(32), nullable=False, default="ANCHOR_EVIDENCE_V4")
    status = Column(String(24), nullable=False, default="PENDING", index=True)
    attempt_count = Column(Integer, nullable=False, default=0)
    next_attempt_at = Column(DateTime)
    lease_token = Column(String(96))
    lease_until = Column(DateTime)
    last_error_code = Column(String(64))
    last_error_detail = Column(Text)
    created_at = Column(DateTime, nullable=False, server_default=func.now())
    updated_at = Column(DateTime, nullable=False, server_default=func.now())


class ChainTransaction(Base):
    __tablename__ = "chain_transactions"
    __table_args__ = (
        UniqueConstraint("network_id", "sender_address", "nonce", name="uq_chain_transaction_sender_nonce"),
        CheckConstraint("nonce >= 0", name="ck_chain_transaction_nonce_nonnegative"),
        CheckConstraint("gas_limit > 0", name="ck_chain_transaction_gas_positive"),
        CheckConstraint("gas_price >= 0", name="ck_chain_transaction_gas_price_nonnegative"),
    )
    id = Column(String(36), primary_key=True)
    outbox_id = Column(String(36), ForeignKey("chain_outbox.id", ondelete="RESTRICT"), nullable=False, unique=True)
    network_id = Column(String(36), ForeignKey("chain_networks.id", ondelete="RESTRICT"), nullable=False)
    deployment_id = Column(String(36), ForeignKey("chain_contract_deployments.id", ondelete="RESTRICT"), nullable=False)
    sender_address = Column(LargeBinary(20), nullable=False)
    nonce = Column(Numeric(20, 0), nullable=False)
    transaction_type = Column(String(32), nullable=False)
    gas_limit = Column(Numeric(20, 0), nullable=False)
    gas_price = Column(Numeric(78, 0), nullable=False)
    raw_signed_transaction = Column(LargeBinary, nullable=False)
    tx_hash = Column(LargeBinary(32), nullable=False, unique=True)
    status = Column(String(24), nullable=False)
    created_at = Column(DateTime, nullable=False, server_default=func.now())
    submitted_at = Column(DateTime)


class ChainRelayerNonceState(Base):
    __tablename__ = "chain_relayer_nonce_state"
    __table_args__ = (
        CheckConstraint("length(sender_address) = 20", name="ck_chain_nonce_sender_len"),
        CheckConstraint("next_nonce >= 0", name="ck_chain_nonce_next_nonnegative"),
    )
    network_id = Column(String(36), ForeignKey("chain_networks.id", ondelete="RESTRICT"), primary_key=True)
    sender_address = Column(LargeBinary(20), primary_key=True)
    next_nonce = Column(Numeric(20, 0), nullable=False)
    updated_at = Column(DateTime, nullable=False, server_default=func.now())


class ChainAnchor(Base):
    __tablename__ = "chain_anchors"
    id = Column(String(36), primary_key=True)
    intent_id = Column(String(36), ForeignKey("chain_anchor_intents.id", ondelete="RESTRICT"), nullable=False, unique=True)
    transaction_id = Column(String(36), ForeignKey("chain_transactions.id", ondelete="RESTRICT"), nullable=False, unique=True)
    network_id = Column(String(36), ForeignKey("chain_networks.id", ondelete="RESTRICT"), nullable=False)
    deployment_id = Column(String(36), ForeignKey("chain_contract_deployments.id", ondelete="RESTRICT"), nullable=False)
    observed_manifest_digest = Column(LargeBinary(32), nullable=False)
    observed_attestation_set_digest = Column(LargeBinary(32), nullable=False)
    observed_attestation_count = Column(Numeric(10, 0), nullable=False)
    observed_evidence_version = Column(Numeric(20, 0), nullable=False)
    observed_at = Column(DateTime, nullable=False, server_default=func.now())


class ChainReceipt(Base):
    __tablename__ = "chain_receipts"
    __table_args__ = (CheckConstraint("receipt_status IN (0, 1)", name="ck_chain_receipt_status"),)
    id = Column(String(36), primary_key=True)
    transaction_id = Column(String(36), ForeignKey("chain_transactions.id", ondelete="RESTRICT"), nullable=False, unique=True)
    tx_hash = Column(LargeBinary(32), nullable=False, unique=True)
    receipt_status = Column(Integer, nullable=False)
    block_number = Column(Numeric(20, 0), nullable=False)
    block_hash = Column(LargeBinary(32), nullable=False)
    gas_used = Column(Numeric(20, 0), nullable=False)
    raw_receipt = Column(JSON, nullable=False)
    observed_at = Column(DateTime, nullable=False, server_default=func.now())


class ChainReconciliationRun(Base):
    __tablename__ = "chain_reconciliation_runs"
    id = Column(String(36), primary_key=True)
    status = Column(String(24), nullable=False)
    started_at = Column(DateTime, nullable=False, server_default=func.now())
    completed_at = Column(DateTime)
    created_at = Column(DateTime, nullable=False, server_default=func.now())


class ChainReconciliationFinding(Base):
    __tablename__ = "chain_reconciliation_findings"
    id = Column(String(36), primary_key=True)
    run_id = Column(String(36), ForeignKey("chain_reconciliation_runs.id", ondelete="RESTRICT"))
    intent_id = Column(String(36), ForeignKey("chain_anchor_intents.id", ondelete="RESTRICT"), nullable=False)
    finding_code = Column(String(64), nullable=False)
    status = Column(String(24), nullable=False, default="OPEN")
    detail = Column(Text)
    created_at = Column(DateTime, nullable=False, server_default=func.now())


class Supplier(Base):
    """Simulated upstream supplier master data."""
    __tablename__ = "suppliers"

    supplier_id = Column(String(64), primary_key=True)
    enterprise_id = Column(String(64), nullable=False, index=True)
    name = Column(String(128), nullable=False)
    country = Column(String(64), nullable=False, default="中国")
    material_category = Column(String(64), nullable=False)
    risk_level = Column(String(16), nullable=False, default="low")
    verified = Column(Boolean, nullable=False, default=True)
    simulated = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, server_default=func.now())


class Factory(Base):
    """Simulated manufacturing site."""
    __tablename__ = "factories"

    factory_id = Column(String(64), primary_key=True)
    enterprise_id = Column(String(64), nullable=False, index=True)
    name = Column(String(128), nullable=False)
    location = Column(String(128), nullable=False)
    grid_region = Column(String(64), nullable=False)
    annual_capacity_mwh = Column(Float, nullable=False, default=0)
    simulated = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, server_default=func.now())


class ProductionLine(Base):
    """Simulated production line and process-energy baseline."""
    __tablename__ = "production_lines"

    line_id = Column(String(64), primary_key=True)
    factory_id = Column(String(64), nullable=False, index=True)
    enterprise_id = Column(String(64), nullable=False, index=True)
    name = Column(String(128), nullable=False)
    process_type = Column(String(64), nullable=False)
    energy_intensity_kwh = Column(Float, nullable=False, default=0)
    status = Column(String(16), nullable=False, default="active")
    simulated = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, server_default=func.now())


class ProductionBatch(Base):
    """Simulated manufacturing batch bound to a battery passport."""
    __tablename__ = "production_batches"

    batch_id = Column(String(64), primary_key=True)
    enterprise_id = Column(String(64), nullable=False, index=True)
    factory_id = Column(String(64), nullable=False, index=True)
    line_id = Column(String(64), nullable=False, index=True)
    supplier_id = Column(String(64), index=True)
    battery_id = Column(String(64), unique=True, index=True)
    production_date = Column(DateTime, nullable=False)
    quantity = Column(Integer, nullable=False, default=1)
    process_parameters = Column(JSON, nullable=False, default=dict)
    quality_score = Column(Float, nullable=False, default=0)
    simulated = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, server_default=func.now())


class MethodologyVersion(Base):
    """Versioned carbon accounting methodology and factor boundary."""
    __tablename__ = "methodology_versions"

    version = Column(String(32), primary_key=True)
    name = Column(String(128), nullable=False)
    standard = Column(String(128), nullable=False)
    boundary = Column(String(64), nullable=False)
    factor_version = Column(String(32), nullable=False)
    effective_from = Column(DateTime, nullable=False)
    status = Column(String(16), nullable=False, default="active")
    rules = Column(JSON, nullable=False, default=dict)
    simulated = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, server_default=func.now())


class AIAnalysisRun(Base):
    """Auditable, explainable quality, prediction, and optimization result."""
    __tablename__ = "ai_analysis_runs"

    id = Column(String(36), primary_key=True)
    battery_id = Column(String(64), nullable=False, index=True)
    enterprise_id = Column(String(64), nullable=False, index=True)
    model_version = Column(String(32), nullable=False)
    input_hash = Column(String(64), nullable=False)
    quality_score = Column(Float, nullable=False)
    predicted_carbon_per_kwh = Column(Float, nullable=False)
    potential_reduction_pct = Column(Float, nullable=False)
    anomaly_flags = Column(JSON, nullable=False, default=list)
    explanation = Column(JSON, nullable=False, default=dict)
    recommended_scenario = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, server_default=func.now(), index=True)


class ConsortiumOrganization(Base):
    """Logical alliance-chain organization."""
    __tablename__ = "consortium_organizations"

    organization_id = Column(String(64), primary_key=True)
    name = Column(String(128), nullable=False)
    organization_type = Column(String(32), nullable=False)
    status = Column(String(32), nullable=False, default="active")
    public_key_fingerprint = Column(String(128))
    created_at = Column(DateTime, server_default=func.now())


class ConsortiumNode(Base):
    """Alliance node inventory without private key material."""
    __tablename__ = "consortium_nodes"

    node_id = Column(String(64), primary_key=True)
    organization_id = Column(String(64), nullable=False, index=True)
    role = Column(String(32), nullable=False, default="validator")
    endpoint = Column(String(256), nullable=False)
    validator_address = Column(String(64), nullable=False, unique=True)
    status = Column(String(32), nullable=False, default="active")
    created_at = Column(DateTime, server_default=func.now())


class OrganizationSigningKey(Base):
    """Phase 3 public registration for an organization-controlled key.

    ``address`` and ``purpose`` remain nullable compatibility columns for the
    earlier signer schema. Phase 3 uses the explicit ethereum_address/key_role and
    organization_signing_key_purposes rows.
    """
    __tablename__ = "organization_signing_keys"
    __table_args__ = (
        UniqueConstraint("organization_id", "key_id", name="uq_organization_signing_key"),
        CheckConstraint("status IN ('PENDING','ACTIVE','RETIRED','REVOKED','active')", name="ck_org_signing_key_status"),
        CheckConstraint("ethereum_address IS NULL OR length(ethereum_address) = 20", name="ck_org_signing_key_address_len"),
        CheckConstraint("public_key IS NULL OR length(public_key) = 65", name="ck_org_signing_key_pubkey_len"),
        CheckConstraint("valid_until IS NULL OR valid_until > valid_from", name="ck_org_signing_key_validity"),
        CheckConstraint("status <> 'REVOKED' OR (revoked_at IS NOT NULL AND revocation_effective_at IS NOT NULL AND revocation_reason IS NOT NULL)", name="ck_org_signing_key_revocation"),
    )

    id = Column(String(36), primary_key=True)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    key_id = Column(String(96), nullable=False, index=True)
    ethereum_address = Column(LargeBinary(20), unique=True, index=True)
    address = Column(String(42), unique=True, index=True)  # compatibility alias
    public_key = Column(LargeBinary(65))
    fingerprint = Column(String(128), nullable=False, unique=True)
    key_role = Column(String(32), nullable=False, default="business")
    algorithm = Column(String(32), nullable=False, default="secp256k1")
    curve = Column(String(32), nullable=False, default="secp256k1")
    signing_scheme = Column(String(64), nullable=False, default="eip712-secp256k1-v1")
    protocol = Column(String(64), nullable=False, default="eip712-secp256k1-v1")
    purpose = Column(String(64), index=True)  # compatibility alias
    status = Column(String(24), nullable=False, default="PENDING", index=True)
    valid_from = Column(DateTime, nullable=False)
    valid_until = Column(DateTime)
    revoked_at = Column(DateTime)
    activated_at = Column(DateTime)
    retired_at = Column(DateTime)
    revocation_effective_at = Column(DateTime)
    revocation_reason = Column(Text)
    created_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"))
    registration_tx = Column(String(80))
    created_at = Column(DateTime, server_default=func.now())


class SignedBusinessOperation(Base):
    """Immutable organization authorization and its chain submission state."""
    __tablename__ = "signed_business_operations"

    operation_id = Column(String(96), primary_key=True)
    operation_type = Column(String(64), nullable=False, index=True)
    organization_id = Column(String(64), nullable=False, index=True)
    operator_id = Column(Integer, nullable=False, index=True)
    resource_id = Column(String(128), nullable=False, index=True)
    signer_key_id = Column(String(96), nullable=False, index=True)
    payload_json = Column(JSON, nullable=False)
    payload_digest = Column(String(64), nullable=False)
    signature = Column(String(132), nullable=False)
    recovered_address = Column(String(42), nullable=False)
    nonce = Column(String(96), nullable=False, unique=True, index=True)
    issued_at = Column(DateTime, nullable=False)
    deadline = Column(DateTime, nullable=False)
    expected_version = Column(Integer, nullable=False)
    protocol = Column(String(64), nullable=False)
    schema_version = Column(String(64), nullable=False)
    status = Column(String(24), nullable=False, default="signed", index=True)
    outbox_id = Column(String(36), unique=True, index=True)
    created_at = Column(DateTime, server_default=func.now())


class CertificateVersion(Base):
    """Immutable certificate artifact and detached organization signature."""
    __tablename__ = "certificate_versions"
    __table_args__ = (
        UniqueConstraint("passport_id", "revision", name="uq_certificate_passport_revision"),
    )

    certificate_version_id = Column(String(96), primary_key=True)
    request_id = Column(Integer, nullable=False, index=True)
    passport_id = Column(String(64), nullable=False, index=True)
    revision = Column(Integer, nullable=False)
    supersedes_id = Column(String(96), index=True)
    claims_json = Column(JSON, nullable=False)
    claims_digest = Column(String(64), nullable=False)
    pdf_path = Column(String(512), nullable=False)
    pdf_sha256 = Column(String(64), nullable=False, index=True)
    signature = Column(String(132), nullable=False)
    issuer_organization_id = Column(String(64), nullable=False, index=True)
    issuer_key_id = Column(String(96), nullable=False, index=True)
    protocol = Column(String(64), nullable=False)
    schema_version = Column(String(64), nullable=False)
    issued_at = Column(DateTime, nullable=False)
    valid_from = Column(DateTime, nullable=False)
    valid_until = Column(DateTime, nullable=False)
    status = Column(String(24), nullable=False, default="issued", index=True)
    chain_operation_id = Column(String(96), unique=True, index=True)
    created_at = Column(DateTime, server_default=func.now())


class CertificateStatusEvent(Base):
    __tablename__ = "certificate_status_events"

    id = Column(String(36), primary_key=True)
    certificate_version_id = Column(String(96), nullable=False, index=True)
    event_type = Column(String(24), nullable=False, index=True)
    reason = Column(Text)
    signed_operation_id = Column(String(96), nullable=False, unique=True)
    tx_hash = Column(String(80), index=True)
    block_number = Column(Integer)
    created_at = Column(DateTime, server_default=func.now())


class Organization(Base):
    """First-class business organization identity, distinct from RBAC role."""
    __tablename__ = "organizations"

    id = Column(String(36), primary_key=True)
    code = Column(String(64), nullable=False, unique=True, index=True)
    name = Column(String(128), nullable=False)
    organization_type = Column(String(32), nullable=False)
    status = Column(String(16), nullable=False, default="ACTIVE", index=True)
    created_at = Column(DateTime, server_default=func.now(), nullable=False)
    updated_at = Column(DateTime, server_default=func.now(), nullable=False)


class EvidenceSchema(Base):
    __tablename__ = "evidence_schemas"
    __table_args__ = (
        UniqueConstraint("schema_id", "schema_version", name="uq_evidence_schema_version"),
        UniqueConstraint("schema_digest", name="uq_evidence_schema_digest"),
        CheckConstraint("length(schema_digest) = 32", name="ck_evidence_schema_digest_len"),
        CheckConstraint("status IN ('DRAFT','ACTIVE','RETIRED')", name="ck_evidence_schema_status"),
    )

    id = Column(String(36), primary_key=True)
    schema_id = Column(String(128), nullable=False, index=True)
    schema_version = Column(String(32), nullable=False)
    definition_json = Column(JSON, nullable=False)
    schema_digest = Column(LargeBinary(32), nullable=False)
    status = Column(String(16), nullable=False, default="DRAFT", index=True)
    created_at = Column(DateTime, server_default=func.now(), nullable=False)
    activated_at = Column(DateTime)
    retired_at = Column(DateTime)


class EvidenceProfile(Base):
    """Versioned business-domain validation above the frozen protocol schema."""
    __tablename__ = "evidence_profiles"
    __table_args__ = (
        UniqueConstraint("profile_id", "profile_version", name="uq_evidence_profile_version"),
        UniqueConstraint("profile_digest", name="uq_evidence_profile_digest"),
        CheckConstraint("length(profile_digest) = 32", name="ck_evidence_profile_digest_len"),
        CheckConstraint("status IN ('DRAFT','ACTIVE','RETIRED')", name="ck_evidence_profile_status"),
    )

    id = Column(String(36), primary_key=True)
    profile_id = Column(String(128), nullable=False, index=True)
    profile_version = Column(String(32), nullable=False)
    schema_id = Column(String(128), nullable=False)
    schema_version = Column(String(32), nullable=False)
    definition_json = Column(JSON, nullable=False)
    profile_digest = Column(LargeBinary(32), nullable=False)
    status = Column(String(16), nullable=False, default="DRAFT", index=True)
    created_at = Column(DateTime, server_default=func.now(), nullable=False)
    activated_at = Column(DateTime)
    retired_at = Column(DateTime)


class EvidenceSeries(Base):
    __tablename__ = "evidence_series"
    __table_args__ = (UniqueConstraint("operation_id", name="uq_evidence_series_operation"),)

    series_id = Column(String(36), primary_key=True)
    subject_type = Column(String(64), nullable=False)
    subject_id = Column(String(128), nullable=False, index=True)
    operation_id = Column(String(128), nullable=False)
    operation_type = Column(String(128), nullable=False)
    created_at = Column(DateTime, server_default=func.now(), nullable=False)
    created_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), index=True)


class EvidencePackage(Base):
    __tablename__ = "evidence_packages"
    __table_args__ = (
        UniqueConstraint("series_id", "evidence_version", name="uq_evidence_package_version"),
        CheckConstraint("evidence_version >= 1", name="ck_evidence_package_version"),
        CheckConstraint("merkle_root IS NULL OR length(merkle_root) = 32", name="ck_evidence_package_root_len"),
        CheckConstraint("manifest_digest IS NULL OR length(manifest_digest) = 32", name="ck_evidence_package_manifest_len"),
        CheckConstraint("previous_manifest_digest IS NULL OR length(previous_manifest_digest) = 32", name="ck_evidence_package_previous_manifest_len"),
        CheckConstraint("status IN ('DRAFT','PREPARED','FINALIZED','SUPERSEDED','CANCELLED')", name="ck_evidence_package_status"),
        CheckConstraint("(evidence_version = 1 AND previous_package_id IS NULL AND previous_manifest_digest IS NULL) OR (evidence_version > 1 AND previous_package_id IS NOT NULL AND previous_manifest_digest IS NOT NULL)", name="ck_evidence_package_version_link"),
    )

    package_id = Column(String(36), primary_key=True)
    series_id = Column(String(36), ForeignKey("evidence_series.series_id", ondelete="RESTRICT"), nullable=False, index=True)
    evidence_version = Column(Integer, nullable=False)
    previous_package_id = Column(String(36), ForeignKey("evidence_packages.package_id", ondelete="RESTRICT"))
    previous_manifest_digest = Column(LargeBinary(32))
    evidence_schema_fk = Column(String(36), ForeignKey("evidence_schemas.id", ondelete="RESTRICT"), nullable=False)
    evidence_profile_fk = Column(String(36), ForeignKey("evidence_profiles.id", ondelete="RESTRICT"))
    evidence_profile_id = synonym("evidence_profile_fk")
    origin_organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), index=True)
    canonicalization_scheme = Column(String(64), nullable=False)
    merkle_scheme = Column(String(64), nullable=False)
    leaf_count = Column(Integer)
    merkle_root = Column(LargeBinary(32))
    manifest_json = Column(JSON)
    manifest_digest = Column(LargeBinary(32), unique=True)
    status = Column(String(16), nullable=False, default="DRAFT", index=True)
    created_at = Column(DateTime, server_default=func.now(), nullable=False)
    prepared_at = Column(DateTime)
    finalized_at = Column(DateTime)
    superseded_at = Column(DateTime)
    cancelled_at = Column(DateTime)
    created_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"))


class EvidenceItem(Base):
    __tablename__ = "evidence_items"
    __table_args__ = (
        UniqueConstraint("package_id", "path", name="uq_evidence_item_package_path"),
        UniqueConstraint("package_id", "leaf_index", name="uq_evidence_item_package_leaf_index"),
        UniqueConstraint("salt", name="uq_evidence_item_salt"),
        CheckConstraint("salt IS NULL OR length(salt) = 32", name="ck_evidence_item_salt_len"),
        CheckConstraint("leaf_hash IS NULL OR length(leaf_hash) = 32", name="ck_evidence_item_leaf_hash_len"),
    )

    id = Column(String(36), primary_key=True)
    package_id = Column(String(36), ForeignKey("evidence_packages.package_id", ondelete="RESTRICT"), nullable=False, index=True)
    path = Column(Text, nullable=False)
    value_type = Column(String(16), nullable=False)
    value_text = Column(Text)
    value_is_null = Column(Boolean, nullable=False, default=False)
    unit = Column(String(32))
    provenance_json = Column(JSON, nullable=False)
    salt = Column(LargeBinary(32))
    leaf_hash = Column(LargeBinary(32))
    leaf_index = Column(Integer)
    created_at = Column(DateTime, server_default=func.now(), nullable=False)
    updated_at = Column(DateTime, server_default=func.now(), nullable=False)


class OrganizationSigningKeyPurpose(Base):
    __tablename__ = "organization_signing_key_purposes"
    signing_key_id = Column(String(36), ForeignKey("organization_signing_keys.id", ondelete="RESTRICT"), primary_key=True)
    purpose = Column(String(64), primary_key=True)


class SigningKeyEvent(Base):
    __tablename__ = "signing_key_events"
    event_id = Column(String(36), primary_key=True)
    signing_key_id = Column(String(36), ForeignKey("organization_signing_keys.id", ondelete="RESTRICT"), nullable=False, index=True)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    event_type = Column(String(24), nullable=False)
    occurred_at = Column(DateTime, nullable=False, server_default=func.now())
    effective_at = Column(DateTime)
    actor_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"))
    reason = Column(Text)
    metadata_json = Column(JSON, nullable=False, default=dict)


class EvidenceAttestationRequirement(Base):
    __tablename__ = "evidence_attestation_requirements"
    __table_args__ = (UniqueConstraint("package_id", "organization_id", "purpose", name="uq_attestation_requirement"),)
    id = Column(String(36), primary_key=True)
    package_id = Column(String(36), ForeignKey("evidence_packages.package_id", ondelete="RESTRICT"), nullable=False, index=True)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False)
    purpose = Column(String(64), nullable=False)
    key_role = Column(String(32), nullable=False)
    created_at = Column(DateTime, nullable=False, server_default=func.now())


class EvidenceAttestation(Base):
    __tablename__ = "evidence_attestations"
    __table_args__ = (
        UniqueConstraint("package_id", "organization_id", "purpose", name="uq_evidence_attestation_scope"),
        UniqueConstraint("signing_key_id", "nonce", name="uq_evidence_attestation_nonce"),
        CheckConstraint("length(manifest_digest) = 32", name="ck_attestation_manifest_len"),
        CheckConstraint("length(typed_data_digest) = 32", name="ck_attestation_typed_digest_len"),
        CheckConstraint("length(nonce) = 32", name="ck_attestation_nonce_len"),
        CheckConstraint("length(signature) = 65", name="ck_attestation_signature_len"),
        CheckConstraint("length(recovered_address) = 20", name="ck_attestation_recovered_len"),
        CheckConstraint("status = 'VALID'", name="ck_attestation_status"),
    )
    attestation_id = Column(String(36), primary_key=True)
    package_id = Column(String(36), ForeignKey("evidence_packages.package_id", ondelete="RESTRICT"), nullable=False, index=True)
    requirement_id = Column(String(36), ForeignKey("evidence_attestation_requirements.id", ondelete="RESTRICT"), nullable=False)
    manifest_digest = Column(LargeBinary(32), nullable=False)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False)
    signing_key_id = Column(String(36), ForeignKey("organization_signing_keys.id", ondelete="RESTRICT"), nullable=False)
    purpose = Column(String(64), nullable=False)
    signing_scheme = Column(String(64), nullable=False, default="eip712-secp256k1-v1")
    eip712_domain_json = Column(JSON, nullable=False)
    assertion_json = Column(JSON, nullable=False)
    typed_data_digest = Column(LargeBinary(32), nullable=False)
    nonce = Column(LargeBinary(32), nullable=False)
    signed_at = Column(DateTime, nullable=False)
    deadline = Column(DateTime, nullable=False)
    signature = Column(LargeBinary(65), nullable=False)
    recovered_address = Column(LargeBinary(20), nullable=False)
    verified_at = Column(DateTime, nullable=False)
    status = Column(String(16), nullable=False, default="VALID")
    created_at = Column(DateTime, nullable=False, server_default=func.now())
