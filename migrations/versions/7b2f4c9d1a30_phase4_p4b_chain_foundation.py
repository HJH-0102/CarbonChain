"""Phase 4 P4-B closure snapshot, anchor intent, and outbox foundation.

Revision ID: 7b2f4c9d1a30
Revises: f0ce8f7cbf67
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "7b2f4c9d1a30"
down_revision = "f0ce8f7cbf67"
branch_labels = None
depends_on = None


def _hash32(name: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(f"length({name}) = 32", name=f"ck_{name}_len")


def upgrade() -> None:
    op.execute("""
    DO $$
    DECLARE table_name text; row_count bigint;
    BEGIN
      FOREACH table_name IN ARRAY ARRAY['chain_outbox','blockchain_transactions',
        'blockchain_receipts','chain_anchors','chain_reconciliation_runs']
      LOOP
        EXECUTE format('SELECT count(*) FROM %I', table_name) INTO row_count;
        IF row_count <> 0 THEN
          RAISE EXCEPTION 'CLEAN_REBUILD_REQUIRED: legacy chain state is non-empty: table=% count=%', table_name, row_count;
        END IF;
      END LOOP;
    END $$;
    """)
    for table in ("blockchain_receipts", "blockchain_transactions", "chain_reconciliation_runs",
                  "chain_anchors", "chain_outbox"):
        op.drop_table(table)

    op.create_table("chain_networks",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("network_key", sa.String(64), nullable=False, unique=True),
        sa.Column("chain_id", sa.Numeric(78, 0), nullable=False),
        sa.Column("consensus", sa.String(16), nullable=False),
        sa.Column("genesis_hash", sa.LargeBinary(32), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("created_at", sa.DateTime(), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("chain_id > 0", name="ck_chain_network_id_positive"),
        sa.CheckConstraint("consensus = 'QBFT'", name="ck_chain_network_consensus"),
        sa.CheckConstraint("length(genesis_hash) = 32", name="ck_chain_network_genesis_len"))
    op.create_table("chain_contract_deployments",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("network_id", sa.String(36), sa.ForeignKey("chain_networks.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("contract_name", sa.String(96), nullable=False),
        sa.Column("contract_version", sa.String(32), nullable=False),
        sa.Column("contract_address", sa.LargeBinary(20), nullable=False),
        sa.Column("source_sha256", sa.LargeBinary(32), nullable=False),
        sa.Column("abi_sha256", sa.LargeBinary(32), nullable=False),
        sa.Column("creation_bytecode_sha256", sa.LargeBinary(32), nullable=False),
        sa.Column("runtime_bytecode_sha256", sa.LargeBinary(32), nullable=False),
        sa.Column("creation_bytecode_keccak256", sa.LargeBinary(32), nullable=False),
        sa.Column("runtime_bytecode_keccak256", sa.LargeBinary(32), nullable=False),
        sa.Column("deploy_tx_hash", sa.LargeBinary(32), nullable=False),
        sa.Column("deploy_block_number", sa.Numeric(20, 0), nullable=False),
        sa.Column("deploy_block_hash", sa.LargeBinary(32), nullable=False),
        sa.Column("governance_address", sa.LargeBinary(20), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("created_at", sa.DateTime(), server_default=sa.func.now(), nullable=False),
        sa.Column("retired_at", sa.DateTime()),
        sa.UniqueConstraint("network_id", "contract_name", "contract_version", name="uq_chain_deployment_version"),
        sa.CheckConstraint("length(contract_address)=20 AND length(governance_address)=20", name="ck_chain_deployment_address_lengths"),
        sa.CheckConstraint("length(source_sha256)=32 AND length(abi_sha256)=32 AND length(creation_bytecode_sha256)=32 AND length(runtime_bytecode_sha256)=32 AND length(creation_bytecode_keccak256)=32 AND length(runtime_bytecode_keccak256)=32 AND length(deploy_tx_hash)=32 AND length(deploy_block_hash)=32", name="ck_chain_deployment_hash_lengths"))
    op.create_table("chain_anchor_intents",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("package_id", sa.String(36), sa.ForeignKey("evidence_packages.package_id", ondelete="RESTRICT"), nullable=False, unique=True),
        sa.Column("package_id_hash", sa.LargeBinary(32), nullable=False, unique=True),
        sa.Column("manifest_digest", sa.LargeBinary(32), nullable=False),
        sa.Column("attestation_set_digest", sa.LargeBinary(32), nullable=False),
        sa.Column("attestation_count", sa.Numeric(10, 0), nullable=False),
        sa.Column("evidence_version", sa.Numeric(20, 0), nullable=False),
        sa.Column("domain_chain_id", sa.Numeric(78, 0)),
        sa.Column("domain_verifying_contract", sa.LargeBinary(20)),
        sa.Column("eligibility_status", sa.String(24), nullable=False),
        sa.Column("block_reason_code", sa.String(64)),
        sa.Column("created_at", sa.DateTime(), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("length(package_id_hash)=32 AND length(manifest_digest)=32 AND length(attestation_set_digest)=32", name="ck_anchor_intent_hash_lengths"),
        sa.CheckConstraint("attestation_count BETWEEN 1 AND 4294967295", name="ck_anchor_intent_count"),
        sa.CheckConstraint("evidence_version BETWEEN 1 AND 18446744073709551615", name="ck_anchor_intent_version"),
        sa.CheckConstraint("domain_verifying_contract IS NULL OR length(domain_verifying_contract)=20", name="ck_anchor_intent_domain_address_len"),
        sa.CheckConstraint("eligibility_status IN ('READY','DOMAIN_INCONSISTENT','TARGET_MISMATCH')", name="ck_anchor_intent_eligibility"))
    op.create_table("chain_anchor_intent_attestations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("intent_id", sa.String(36), sa.ForeignKey("chain_anchor_intents.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("requirement_id", sa.String(36), sa.ForeignKey("evidence_attestation_requirements.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("attestation_id", sa.String(36), sa.ForeignKey("evidence_attestations.attestation_id", ondelete="RESTRICT"), nullable=False),
        sa.Column("assertion_digest", sa.LargeBinary(32), nullable=False),
        sa.Column("signature_hash", sa.LargeBinary(32), nullable=False),
        sa.Column("attestation_leaf", sa.LargeBinary(32), nullable=False),
        sa.Column("created_at", sa.DateTime(), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("intent_id", "requirement_id", name="uq_anchor_snapshot_requirement"),
        sa.UniqueConstraint("intent_id", "attestation_id", name="uq_anchor_snapshot_attestation"),
        sa.UniqueConstraint("intent_id", "attestation_leaf", name="uq_anchor_snapshot_leaf"),
        sa.CheckConstraint("length(assertion_digest)=32 AND length(signature_hash)=32 AND length(attestation_leaf)=32", name="ck_anchor_snapshot_hash_lengths"))
    op.create_table("chain_outbox",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("intent_id", sa.String(36), sa.ForeignKey("chain_anchor_intents.id", ondelete="RESTRICT"), nullable=False, unique=True),
        sa.Column("operation_type", sa.String(32), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("next_attempt_at", sa.DateTime()), sa.Column("lease_token", sa.String(96)),
        sa.Column("lease_until", sa.DateTime()), sa.Column("last_error_code", sa.String(64)),
        sa.Column("last_error_detail", sa.Text()),
        sa.Column("created_at", sa.DateTime(), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("operation_type='ANCHOR_EVIDENCE_V4'", name="ck_chain_outbox_operation"),
        sa.CheckConstraint("status IN ('PENDING','LEASED','SIGNED','SUBMITTED','CONFIRMED','RETRY_WAIT','MANUAL_REVIEW','CONFLICT')", name="ck_chain_outbox_status"),
        sa.CheckConstraint("attempt_count >= 0", name="ck_chain_outbox_attempts"))
    op.create_index("ix_chain_outbox_status", "chain_outbox", ["status"])
    op.create_table("chain_transactions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("outbox_id", sa.String(36), sa.ForeignKey("chain_outbox.id", ondelete="RESTRICT"), nullable=False, unique=True),
        sa.Column("network_id", sa.String(36), sa.ForeignKey("chain_networks.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("deployment_id", sa.String(36), sa.ForeignKey("chain_contract_deployments.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("sender_address", sa.LargeBinary(20), nullable=False), sa.Column("nonce", sa.Numeric(20, 0), nullable=False),
        sa.Column("transaction_type", sa.String(32), nullable=False), sa.Column("gas_limit", sa.Numeric(20, 0), nullable=False),
        sa.Column("gas_price", sa.Numeric(78, 0), nullable=False), sa.Column("raw_signed_transaction", sa.LargeBinary(), nullable=False),
        sa.Column("tx_hash", sa.LargeBinary(32), nullable=False, unique=True), sa.Column("status", sa.String(24), nullable=False),
        sa.Column("created_at", sa.DateTime(), server_default=sa.func.now(), nullable=False), sa.Column("submitted_at", sa.DateTime()),
        sa.CheckConstraint("length(sender_address)=20 AND length(tx_hash)=32", name="ck_chain_transaction_lengths"))
    op.create_table("chain_relayer_nonce_state",
        sa.Column("network_id", sa.String(36), sa.ForeignKey("chain_networks.id", ondelete="RESTRICT"), primary_key=True),
        sa.Column("sender_address", sa.LargeBinary(20), primary_key=True),
        sa.Column("next_nonce", sa.Numeric(20, 0), nullable=False),
        sa.Column("updated_at", sa.DateTime(), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("length(sender_address)=20", name="ck_chain_nonce_sender_len"))
    op.create_table("chain_anchors",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("intent_id", sa.String(36), sa.ForeignKey("chain_anchor_intents.id", ondelete="RESTRICT"), nullable=False, unique=True),
        sa.Column("transaction_id", sa.String(36), sa.ForeignKey("chain_transactions.id", ondelete="RESTRICT"), nullable=False, unique=True),
        sa.Column("network_id", sa.String(36), sa.ForeignKey("chain_networks.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("deployment_id", sa.String(36), sa.ForeignKey("chain_contract_deployments.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("observed_manifest_digest", sa.LargeBinary(32), nullable=False),
        sa.Column("observed_attestation_set_digest", sa.LargeBinary(32), nullable=False),
        sa.Column("observed_attestation_count", sa.Numeric(10, 0), nullable=False),
        sa.Column("observed_evidence_version", sa.Numeric(20, 0), nullable=False),
        sa.Column("observed_at", sa.DateTime(), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("length(observed_manifest_digest)=32 AND length(observed_attestation_set_digest)=32", name="ck_chain_anchor_hash_lengths"))
    op.create_table("chain_receipts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("transaction_id", sa.String(36), sa.ForeignKey("chain_transactions.id", ondelete="RESTRICT"), nullable=False, unique=True),
        sa.Column("tx_hash", sa.LargeBinary(32), nullable=False, unique=True),
        sa.Column("receipt_status", sa.Integer(), nullable=False), sa.Column("block_number", sa.Numeric(20, 0), nullable=False),
        sa.Column("block_hash", sa.LargeBinary(32), nullable=False), sa.Column("gas_used", sa.Numeric(20, 0), nullable=False),
        sa.Column("raw_receipt", postgresql.JSONB(), nullable=False),
        sa.Column("observed_at", sa.DateTime(), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("length(tx_hash)=32 AND length(block_hash)=32", name="ck_chain_receipt_hash_lengths"))
    op.create_table("chain_reconciliation_runs",
        sa.Column("id", sa.String(36), primary_key=True), sa.Column("status", sa.String(24), nullable=False),
        sa.Column("started_at", sa.DateTime(), server_default=sa.func.now(), nullable=False),
        sa.Column("completed_at", sa.DateTime()), sa.Column("created_at", sa.DateTime(), server_default=sa.func.now(), nullable=False))
    op.create_table("chain_reconciliation_findings",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("run_id", sa.String(36), sa.ForeignKey("chain_reconciliation_runs.id", ondelete="RESTRICT")),
        sa.Column("intent_id", sa.String(36), sa.ForeignKey("chain_anchor_intents.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("finding_code", sa.String(64), nullable=False), sa.Column("status", sa.String(24), nullable=False),
        sa.Column("detail", sa.Text()), sa.Column("created_at", sa.DateTime(), server_default=sa.func.now(), nullable=False))

    op.execute("""
    CREATE OR REPLACE FUNCTION cc_p4b_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN RAISE EXCEPTION '% is immutable', TG_TABLE_NAME; END $$;
    CREATE TRIGGER p4b_anchor_intent_immutable BEFORE UPDATE OR DELETE ON chain_anchor_intents
      FOR EACH ROW EXECUTE FUNCTION cc_p4b_immutable();
    CREATE TRIGGER p4b_anchor_snapshot_immutable BEFORE UPDATE OR DELETE ON chain_anchor_intent_attestations
      FOR EACH ROW EXECUTE FUNCTION cc_p4b_immutable();
    """)


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS cc_p4b_immutable() CASCADE")
    for table in ("chain_reconciliation_findings", "chain_reconciliation_runs", "chain_receipts",
                  "chain_anchors", "chain_relayer_nonce_state", "chain_transactions", "chain_outbox",
                  "chain_anchor_intent_attestations", "chain_anchor_intents",
                  "chain_contract_deployments", "chain_networks"):
        op.drop_table(table)
    # Downgrade recreates empty compatibility tables only; upgrade refuses non-empty legacy state.
    op.create_table("chain_outbox", sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("event_type", sa.String(48), nullable=False), sa.Column("aggregate_id", sa.String(128), nullable=False),
        sa.Column("idempotency_key", sa.String(160), nullable=False, unique=True), sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False), sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime()), sa.Column("locked_at", sa.DateTime()), sa.Column("processed_at", sa.DateTime()),
        sa.Column("last_error", sa.Text()), sa.Column("created_at", sa.DateTime(), server_default=sa.func.now()))
    op.create_table("blockchain_transactions", sa.Column("id", sa.String(36), primary_key=True))
    op.create_table("blockchain_receipts", sa.Column("id", sa.Integer(), primary_key=True))
    op.create_table("chain_anchors", sa.Column("id", sa.Integer(), primary_key=True))
    op.create_table("chain_reconciliation_runs", sa.Column("id", sa.String(36), primary_key=True))
