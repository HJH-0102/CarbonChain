"""P4-D dedicated worker entry point.

The process has no HTTP server.  It is started explicitly with
``CARBONCHAIN_P4D_RELAYER_ENABLED=true`` and receives only the configured
trusted target, validator RPCs, and its own key file.
"""
from __future__ import annotations

import logging
import os
import random
import time
import uuid
from datetime import timedelta

from database import SessionLocal
from config import CHAIN_V4_RELAYER_POLL_SECONDS, CHAIN_V4_RELAYER_RPC_URLS
from relayer import (
    RelayerError, RpcQuorum, _as_utc, _now, bootstrap_nonce, claim_outbox,
    broadcast_persisted, confirm, detect_nonce_divergence, load_relayer_account,
    mark_submitted, resolve_target, reconcile_signed, reconcile_submitted, sign_and_persist,
)
from models import ChainAnchorIntent, ChainOutbox, ChainTransaction
from models import ChainReconciliationFinding

logger = logging.getLogger("carbonchain.p4d-worker")


def reconcile_confirmed_business_states(db) -> int:
    """Apply idempotent projections for anchors confirmed by an older worker."""
    from certificate_evidence_integration import reconcile_confirmed_certificate_projection

    count = 0
    rows = (db.query(ChainOutbox, ChainAnchorIntent)
            .join(ChainAnchorIntent, ChainAnchorIntent.id == ChainOutbox.intent_id)
            .filter(ChainOutbox.status == "CONFIRMED")
            .all())
    for _outbox, intent in rows:
        if reconcile_confirmed_certificate_projection(db, package_id=intent.package_id):
            count += 1
    if count:
        db.commit()
    return count


def _failure(db, outbox, code: str, detail: str) -> None:
    if outbox.lease_until and _as_utc(outbox.lease_until) > _now():
        if code in {"CHAIN_DOMAIN_MISMATCH", "CHAIN_INTEGRITY_FAULT", "NONCE_DIVERGENCE", "ANCHOR_CONFLICT", "RECEIPT_REVERTED"}:
            outbox.status = "CONFLICT" if code == "ANCHOR_CONFLICT" else "MANUAL_REVIEW"
            outbox.last_error_code = code
            if code in {"NONCE_DIVERGENCE", "ANCHOR_CONFLICT"}:
                finding = db.query(ChainReconciliationFinding).filter_by(
                    intent_id=outbox.intent_id, finding_code=code, status="OPEN"
                ).first()
                if not finding:
                    db.add(ChainReconciliationFinding(
                        id=str(uuid.uuid4()), intent_id=outbox.intent_id,
                        finding_code=code, status="OPEN", detail=detail[:2000]
                    ))
        else:
            outbox.status = "RETRY_WAIT"
            outbox.last_error_code = code
            base = min(300, 2 ** min(outbox.attempt_count, 8))
            jitter = random.uniform(0, min(1.0, base * 0.25))
            outbox.next_attempt_at = _now() + timedelta(seconds=base + jitter)
        outbox.last_error_detail = detail[:2000]
        outbox.updated_at = _now()
        db.commit()


def deliver_once() -> bool:
    db = SessionLocal()
    try:
        reconcile_confirmed_business_states(db)
        outbox = claim_outbox(db)
        if outbox is None:
            return False
        account = load_relayer_account()
        target = resolve_target(db, account.address)
        quorum = RpcQuorum(CHAIN_V4_RELAYER_RPC_URLS)

        # All network calls happen after claim commit and before signing DB TX.
        clients = quorum.identity(target)
        existing = db.query(ChainTransaction).filter_by(outbox_id=outbox.id).one_or_none()
        if existing and existing.status == "SUBMITTED":
            # Receipt recovery must reuse the durable transaction and nonce.
            # SUBMITTED rows are claimed by the reconciliation path, not signed.
            reconcile_submitted(db, outbox.id, outbox.lease_token, target, quorum)
            return True
        if existing and existing.status == "SIGNED":
            if reconcile_signed(db, outbox.id, outbox.lease_token, target, quorum, [client for client, _ in clients]):
                return True
        bootstrap_nonce(db, target, quorum, account.address)
        transaction = sign_and_persist(db, outbox.id, outbox.lease_token, target, account)
        already_submitted = transaction.status == "SUBMITTED"
        db.commit()  # raw bytes, tx hash, and nonce are durable before broadcast.

        raw = transaction.raw_signed_transaction
        if not already_submitted:
            try:
                broadcast_persisted(clients[0][0], transaction)
            except RelayerError as exc:
                if exc.code == "RPC_BROADCAST_FAILED" and "nonce too low" in str(exc).lower():
                    if detect_nonce_divergence(db, outbox.id, outbox.lease_token, target, quorum,
                                               [client for client, _ in clients]):
                        return False
                raise
            mark_submitted(db, transaction.id, outbox.lease_token)

        expected = {
            "package_id_hash": target_bytes32(db, outbox.intent_id, "package_id_hash"),
            "manifest_digest": target_bytes32(db, outbox.intent_id, "manifest_digest"),
            "attestation_set_digest": target_bytes32(db, outbox.intent_id, "attestation_set_digest"),
            "evidence_version": target_int(db, outbox.intent_id, "evidence_version"),
            "attestation_count": target_int(db, outbox.intent_id, "attestation_count"),
        }
        receipt, block, anchor = quorum.receipt_quorum([client for client, _ in clients], transaction.tx_hash, target, expected)
        confirm(db, transaction.id, outbox.lease_token, receipt, block, anchor)
        return True
    except RelayerError as exc:
        db.rollback()
        try:
            if 'outbox' in locals() and outbox:
                _failure(db, outbox, exc.code, str(exc))
        except Exception:
            db.rollback()
        logger.warning("P4-D delivery stopped: %s", exc)
        return False
    except Exception as exc:
        db.rollback()
        try:
            if 'outbox' in locals() and outbox:
                _failure(db, outbox, "RETRYABLE_DELIVERY_ERROR", str(exc))
        except Exception:
            db.rollback()
        logger.exception("P4-D delivery failed")
        return False
    finally:
        db.close()


def _normalize_hash(value) -> bytes:
    if isinstance(value, bytes):
        return value
    return bytes.fromhex(str(value).removeprefix("0x"))


def target_bytes32(db, intent_id: str, field: str) -> bytes:
    from models import ChainAnchorIntent
    return bytes(getattr(db.get(ChainAnchorIntent, intent_id), field))


def target_int(db, intent_id: str, field: str) -> int:
    from models import ChainAnchorIntent
    return int(getattr(db.get(ChainAnchorIntent, intent_id), field))


def main() -> None:
    if os.getenv("CARBONCHAIN_P4D_RELAYER_ENABLED", "false").lower() not in {"1", "true", "yes", "on"}:
        raise SystemExit("P4-D relayer disabled; set CARBONCHAIN_P4D_RELAYER_ENABLED=true in the dedicated worker only")
    logging.basicConfig(level=os.getenv("CARBONCHAIN_LOG_LEVEL", "INFO"))
    while True:
        deliver_once()
        time.sleep(CHAIN_V4_RELAYER_POLL_SECONDS)


if __name__ == "__main__":
    main()
