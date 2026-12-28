"""P4-D delivery invariants; P4-B remains frozen."""
from alembic import op
import sqlalchemy as sa

revision = "c41d7e8a9b20"
down_revision = "7b2f4c9d1a30"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_chain_transaction_sender_nonce",
        "chain_transactions",
        ["network_id", "sender_address", "nonce"],
    )
    op.create_check_constraint("ck_chain_transaction_nonce_nonnegative", "chain_transactions", "nonce >= 0")
    op.create_check_constraint("ck_chain_transaction_gas_positive", "chain_transactions", "gas_limit > 0")
    op.create_check_constraint("ck_chain_transaction_gas_price_nonnegative", "chain_transactions", "gas_price >= 0")
    op.create_check_constraint("ck_chain_nonce_next_nonnegative", "chain_relayer_nonce_state", "next_nonce >= 0")
    op.create_check_constraint("ck_chain_receipt_status", "chain_receipts", "receipt_status IN (0, 1)")


def downgrade() -> None:
    op.drop_constraint("ck_chain_receipt_status", "chain_receipts", type_="check")
    op.drop_constraint("ck_chain_nonce_next_nonnegative", "chain_relayer_nonce_state", type_="check")
    op.drop_constraint("ck_chain_transaction_gas_price_nonnegative", "chain_transactions", type_="check")
    op.drop_constraint("ck_chain_transaction_gas_positive", "chain_transactions", type_="check")
    op.drop_constraint("ck_chain_transaction_nonce_nonnegative", "chain_transactions", type_="check")
    op.drop_constraint("uq_chain_transaction_sender_nonce", "chain_transactions", type_="unique")
