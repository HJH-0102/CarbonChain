"""P4-D V4 relayer core.

This module is intentionally a worker-only boundary.  It has no FastAPI
routes and never exposes signing or arbitrary transaction APIs.
"""
from __future__ import annotations

import json
import logging
import os
import random
import secrets
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from eth_account import Account
from eth_utils import keccak
from keccak_identity import canonical_keccak
from sqlalchemy import and_, or_, select, text
from sqlalchemy.orm import Session, sessionmaker
from web3 import Web3
from web3.exceptions import TransactionNotFound
from web3.middleware import ExtraDataToPOAMiddleware

from config import (
    CHAIN_V4_ABI_PATH, CHAIN_V4_DEPLOYMENT_ID, CHAIN_V4_GENESIS_HASH,
    CHAIN_V4_NETWORK_ID, CHAIN_V4_RELAYER_GAS_LIMIT, CHAIN_V4_RELAYER_KEY_FILE,
    CHAIN_V4_RELAYER_LEASE_SECONDS, CHAIN_V4_RELAYER_RPC_URLS,
    CHAIN_V4_RUNTIME_KECCAK, CHAIN_V4_TARGET_CHAIN_ID,
    CHAIN_V4_TARGET_CONTRACT_ADDRESS, CHAIN_V4_VALIDATOR_ADDRESSES,
)
from models import (
    ChainAnchor, ChainAnchorIntent, ChainContractDeployment, ChainNetwork,
    ChainOutbox, ChainReceipt, ChainReconciliationFinding, ChainReconciliationRun,
    ChainRelayerNonceState, ChainTransaction, EvidencePackage,
)

logger = logging.getLogger("carbonchain.p4d-relayer")
UTC = timezone.utc


class RelayerError(RuntimeError):
    def __init__(self, code: str, message: str = ""):
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code


@dataclass(frozen=True)
class TrustedTarget:
    network_id: str
    deployment_id: str
    chain_id: int
    contract_address: str
    genesis_hash: str
    runtime_keccak: str
    sender: str


@dataclass(frozen=True)
class IdentityObservation:
    chain_id: int
    genesis_hash: str
    runtime_keccak: str
    validators: frozenset[str]


def _hex(value: Any) -> str:
    if isinstance(value, bytes):
        return "0x" + value.hex()
    return str(value).lower()


def _raw32(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    return bytes.fromhex(str(value).removeprefix("0x"))


def _json_value(value: Any) -> Any:
    """Convert Web3 AttributeDict/HexBytes values into JSON-safe values."""
    if isinstance(value, (bytes, bytearray)):
        return "0x" + bytes(value).hex()
    if isinstance(value, Mapping):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    return value


def _now() -> datetime:
    return datetime.now(UTC)


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class RpcQuorum:
    def __init__(self, urls: Iterable[str], web3_factory: Callable[[str], Web3] | None = None):
        self.urls = tuple(urls)
        self.web3_factory = web3_factory or (lambda url: Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 8})))
        self.clients = []
        for url in self.urls:
            web3 = self.web3_factory(url)
            web3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
            self.clients.append((url, web3))

    @staticmethod
    def _rpc(web3: Web3, method: str, params: list[Any]) -> Any:
        response = web3.provider.make_request(method, params)
        if response.get("error"):
            raise RelayerError("RPC_UNAVAILABLE", f"{method}: {response['error']}")
        return response["result"]

    def _validators(self, web3: Web3) -> frozenset[str]:
        values = self._rpc(web3, "qbft_getValidatorsByBlockNumber", ["latest"])
        return frozenset(str(value).lower() for value in values)

    def identity(self, target: TrustedTarget) -> list[tuple[Web3, IdentityObservation]]:
        expected_validators = frozenset(target_validators())
        observations: list[tuple[Web3, IdentityObservation]] = []
        unavailable = 0
        reachable = 0
        for _url, web3 in self.clients:
            try:
                chain_id = int(web3.eth.chain_id)
                genesis = _hex(web3.eth.get_block(0).hash)
                runtime = canonical_keccak(Web3.keccak(bytes(web3.eth.get_code(target.contract_address))))
                validators = self._validators(web3)
            except Exception as exc:
                if isinstance(exc, RelayerError) and exc.code not in {"RPC_UNAVAILABLE"}:
                    reachable += 1
                else:
                    unavailable += 1
                logger.info("trusted RPC unavailable: %s", type(exc).__name__)
                continue
            reachable += 1
            observation = IdentityObservation(chain_id, genesis.lower(), runtime.lower(), validators)
            if chain_id != target.chain_id or genesis.removeprefix("0x") != target.genesis_hash.removeprefix("0x").lower():
                continue
            if runtime != canonical_keccak(target.runtime_keccak):
                continue
            if expected_validators and validators != expected_validators:
                continue
            observations.append((web3, observation))
        groups: dict[IdentityObservation, list[Web3]] = {}
        for web3, observation in observations:
            groups.setdefault(observation, []).append(web3)
        if not groups:
            if reachable == 0:
                raise RelayerError("RPC_UNAVAILABLE", "all trusted RPCs are unavailable")
            raise RelayerError("CHAIN_DOMAIN_MISMATCH", "no trusted RPC matched the deployment identity")
        winner = max(groups.items(), key=lambda item: len(item[1]))
        if len(winner[1]) < 3:
            if len(observations) < 3 and unavailable > 0:
                raise RelayerError("RPC_UNAVAILABLE", "insufficient trusted RPC availability")
            raise RelayerError("CHAIN_INTEGRITY_FAULT", "fewer than 3 trusted RPCs agree")
        return [(web3, winner[0]) for web3 in winner[1]]

    def nonce_observation(self, clients: Iterable[Web3], sender: str, nonce: int) -> str | None:
        """Return a quorum-observed tx hash for sender+nonce, when available."""
        values: list[str] = []
        for web3 in clients:
            try:
                result = self._rpc(web3, "eth_getTransactionBySenderAndNonce", [sender, hex(int(nonce))])
                if result and result.get("hash"):
                    values.append(str(result["hash"]).lower())
            except Exception:
                continue
        if not values:
            return None
        counts = {value: values.count(value) for value in set(values)}
        value, count = max(counts.items(), key=lambda item: item[1])
        if count < 3:
            raise RelayerError("CHAIN_INTEGRITY_FAULT", "trusted RPC nonce observation disagrees")
        return value

    def receipt_quorum(self, clients: Iterable[Web3], tx_hash: bytes, target: TrustedTarget, expected: dict[str, Any]):
        candidates = []
        tx_text = "0x" + tx_hash.hex()
        for web3 in clients:
            try:
                receipt = web3.eth.get_transaction_receipt(tx_text)
                if receipt is None:
                    continue
                block = web3.eth.get_block(receipt.blockNumber)
                anchor = web3.eth.contract(address=target.contract_address, abi=load_abi()).functions.getAnchor(expected["package_id_hash"]).call()
                candidates.append((receipt, block, anchor))
            except (TransactionNotFound, Exception) as exc:
                logger.info("receipt observation unavailable: %s", type(exc).__name__)
        if len(candidates) < 3:
            raise RelayerError("RECEIPT_QUORUM_PENDING")
        groups = {}
        for receipt, block, anchor in candidates:
            key = (_hex(receipt.transactionHash), int(receipt.blockNumber), _hex(block.hash))
            groups.setdefault(key, []).append((receipt, block, anchor))
        winner = max(groups.values(), key=len)
        if len(winner) < 3:
            raise RelayerError("CHAIN_INTEGRITY_FAULT", "receipt block hash disagreement")
        receipt, block, anchor = winner[0]
        values = tuple(anchor)
        expected_values = (expected["manifest_digest"], expected["attestation_set_digest"], expected["evidence_version"], expected["attestation_count"])
        if tuple(values[:4]) != expected_values:
            raise RelayerError("ANCHOR_CONFLICT", "getAnchor differs from immutable intent")
        if int(receipt.status) != 1:
            raise RelayerError("RECEIPT_REVERTED")
        return receipt, block, anchor

    def anchor_quorum(self, clients: Iterable[Web3], target: TrustedTarget,
                      package_id_hash: bytes) -> tuple[Any, ...] | None:
        """Observe getAnchor without requiring a transaction receipt first."""
        observations: list[tuple[Any, ...]] = []
        for web3 in clients:
            try:
                anchor = web3.eth.contract(address=target.contract_address, abi=load_abi()).functions.getAnchor(package_id_hash).call()
                values = tuple(anchor)
                if len(values) < 4 or not any(values[:4]):
                    continue
                observations.append(values)
            except Exception as exc:
                logger.info("anchor observation unavailable: %s", type(exc).__name__)
        if not observations:
            return None
        groups: dict[tuple[Any, ...], int] = {}
        for values in observations:
            key = tuple(values[:4])
            groups[key] = groups.get(key, 0) + 1
        winner, count = max(groups.items(), key=lambda item: item[1])
        if count < 3:
            raise RelayerError("CHAIN_INTEGRITY_FAULT", "trusted getAnchor observations disagree")
        return winner


def load_abi() -> list[dict[str, Any]]:
    return json.loads(Path(CHAIN_V4_ABI_PATH).read_text(encoding="utf-8"))


def target_validators() -> tuple[str, ...]:
    return CHAIN_V4_VALIDATOR_ADDRESSES


def resolve_target(db: Session, sender: str) -> TrustedTarget:
    if not CHAIN_V4_NETWORK_ID or not CHAIN_V4_DEPLOYMENT_ID:
        raise RelayerError("TRUSTED_TARGET_NOT_CONFIGURED")
    network = db.get(ChainNetwork, CHAIN_V4_NETWORK_ID)
    deployment = db.get(ChainContractDeployment, CHAIN_V4_DEPLOYMENT_ID)
    if not network or not deployment or deployment.network_id != network.id:
        raise RelayerError("TRUSTED_TARGET_NOT_FOUND")
    return TrustedTarget(network.id, deployment.id, int(network.chain_id), Web3.to_checksum_address("0x" + deployment.contract_address.hex()),
                         "0x" + network.genesis_hash.hex(), canonical_keccak(deployment.runtime_bytecode_keccak256), sender)


def claim_outbox(db: Session, lease_seconds: int = CHAIN_V4_RELAYER_LEASE_SECONDS) -> ChainOutbox | None:
    now = _now()
    row = (db.execute(select(ChainOutbox).where(or_(
        ChainOutbox.status == "PENDING",
        and_(ChainOutbox.status == "RETRY_WAIT", or_(ChainOutbox.next_attempt_at.is_(None), ChainOutbox.next_attempt_at <= now)),
        and_(ChainOutbox.status == "LEASED", ChainOutbox.lease_until < now),
        and_(ChainOutbox.status == "SIGNED", ChainOutbox.lease_until < now),
        and_(ChainOutbox.status == "SUBMITTED", ChainOutbox.lease_until < now),
    )).order_by(ChainOutbox.created_at).with_for_update(skip_locked=True).limit(1)).scalar_one_or_none())
    if row is None:
        return None
    row.status = "LEASED"
    row.lease_token = secrets.token_urlsafe(48)
    row.lease_until = now + timedelta(seconds=lease_seconds)
    row.attempt_count += 1
    row.updated_at = now
    db.commit()
    db.refresh(row)
    return row


def _lease_check(db: Session, outbox_id: str, token: str) -> ChainOutbox:
    row = db.get(ChainOutbox, outbox_id)
    if not row or row.status != "LEASED" or row.lease_token != token or not row.lease_until or _as_utc(row.lease_until) <= _now():
        raise RelayerError("LEASE_LOST")
    return row


def bootstrap_nonce(db: Session, target: TrustedTarget, rpc: RpcQuorum, sender: str) -> ChainRelayerNonceState:
    clients = rpc.identity(target)
    nonces = [int(client.eth.get_transaction_count(sender, "pending")) for client, _ in clients]
    counts = {value: nonces.count(value) for value in set(nonces)}
    nonce, agreement = max(counts.items(), key=lambda item: item[1])
    if agreement < 3:
        raise RelayerError("CHAIN_INTEGRITY_FAULT", "trusted RPC nonce disagreement")
    existing = db.get(ChainRelayerNonceState, (target.network_id, bytes.fromhex(sender.removeprefix("0x"))))
    if existing:
        if nonce > int(existing.next_nonce):
            raise RelayerError("NONCE_DIVERGENCE", "chain advanced beyond local nonce authority")
        return existing
    state = ChainRelayerNonceState(network_id=target.network_id, sender_address=bytes.fromhex(sender.removeprefix("0x")), next_nonce=nonce)
    db.add(state); db.commit(); return state


def sign_and_persist(db: Session, outbox_id: str, lease_token: str, target: TrustedTarget, account: Account, gas_limit: int = CHAIN_V4_RELAYER_GAS_LIMIT) -> ChainTransaction:
    row = _lease_check(db, outbox_id, lease_token)
    intent = db.get(ChainAnchorIntent, row.intent_id)
    if not intent or intent.eligibility_status != "READY":
        raise RelayerError("INTENT_NOT_READY")
    state = db.execute(select(ChainRelayerNonceState).where(
        ChainRelayerNonceState.network_id == target.network_id,
        ChainRelayerNonceState.sender_address == bytes.fromhex(account.address[2:]),
    ).with_for_update()).scalar_one_or_none()
    if state is None:
        raise RelayerError("NONCE_NOT_BOOTSTRAPPED")
    existing = db.query(ChainTransaction).filter_by(outbox_id=row.id).one_or_none()
    if existing:
        return existing
    nonce = int(state.next_nonce)
    contract = Web3().eth.contract(address=target.contract_address, abi=load_abi())
    data = contract.functions.anchorEvidence(intent.package_id_hash, intent.manifest_digest, intent.attestation_set_digest,
                                             int(intent.attestation_count), int(intent.evidence_version))._encode_transaction_data()
    tx = {"nonce": nonce, "gasPrice": 0, "gas": gas_limit, "to": target.contract_address,
          "value": 0, "data": data, "chainId": target.chain_id}
    signed = account.sign_transaction(tx)
    raw = bytes(signed.raw_transaction)
    tx_hash = bytes(signed.hash)
    transaction = ChainTransaction(id=str(uuid.uuid4()), outbox_id=row.id, network_id=target.network_id,
                                   deployment_id=target.deployment_id, sender_address=bytes.fromhex(account.address[2:]),
                                   nonce=nonce, transaction_type="EIP155_LEGACY", gas_limit=gas_limit, gas_price=0,
                                   raw_signed_transaction=raw, tx_hash=tx_hash, status="SIGNED")
    db.add(transaction); state.next_nonce = nonce + 1; row.status = "SIGNED"; row.updated_at = _now(); db.flush()
    return transaction


def mark_submitted(db: Session, transaction_id: str, lease_token: str) -> None:
    tx = db.get(ChainTransaction, transaction_id); row = db.get(ChainOutbox, tx.outbox_id if tx else "")
    if not tx or not row or row.lease_token != lease_token: raise RelayerError("LEASE_LOST")
    tx.status = "SUBMITTED"; tx.submitted_at = _now(); row.status = "SUBMITTED"; row.updated_at = _now(); db.commit()


def confirm(db: Session, transaction_id: str, lease_token: str, receipt: Any, block: Any, anchor: Any) -> None:
    tx = db.get(ChainTransaction, transaction_id); row = db.get(ChainOutbox, tx.outbox_id if tx else "")
    if not tx or not row or row.lease_token != lease_token: raise RelayerError("LEASE_LOST")
    if int(receipt.status) != 1: raise RelayerError("RECEIPT_REVERTED")
    intent = db.get(ChainAnchorIntent, row.intent_id)
    raw_receipt = _json_value(dict(receipt))
    existing_receipt = db.query(ChainReceipt).filter_by(transaction_id=tx.id).one_or_none()
    existing_anchor = db.query(ChainAnchor).filter_by(intent_id=intent.id).one_or_none()
    if existing_receipt and existing_anchor:
        _reconcile_confirmed_business_state(db, intent.package_id)
        tx.status = "CONFIRMED"; row.status = "CONFIRMED"; row.last_error_code = None; row.last_error_detail = None; row.updated_at = _now(); db.commit(); return
    db.add(ChainReceipt(id=str(uuid.uuid4()), transaction_id=tx.id, tx_hash=tx.tx_hash, receipt_status=1,
                        block_number=int(receipt.blockNumber), block_hash=_raw32(block.hash), gas_used=int(receipt.gasUsed), raw_receipt=raw_receipt))
    db.add(ChainAnchor(id=str(uuid.uuid4()), intent_id=intent.id, transaction_id=tx.id, network_id=tx.network_id,
                       deployment_id=tx.deployment_id, observed_manifest_digest=_raw32(anchor[0]),
                       observed_attestation_set_digest=_raw32(anchor[1]), observed_attestation_count=int(anchor[3]), observed_evidence_version=int(anchor[2])))
    _reconcile_confirmed_business_state(db, intent.package_id)
    tx.status = "CONFIRMED"; row.status = "CONFIRMED"; row.last_error_code = None; row.last_error_detail = None; row.updated_at = _now(); db.commit()


def _reconcile_confirmed_business_state(db: Session, package_id: str) -> None:
    """Apply only the narrow business projection attached to this anchor."""
    from certificate_evidence_integration import reconcile_confirmed_certificate_projection

    reconcile_confirmed_certificate_projection(db, package_id=package_id)


def record_finding(db: Session, intent_id: str, code: str, detail: str = "") -> None:
    run = ChainReconciliationRun(id=str(uuid.uuid4()), status="OPEN")
    db.add(run); db.flush(); db.add(ChainReconciliationFinding(id=str(uuid.uuid4()), run_id=run.id, intent_id=intent_id, finding_code=code, detail=detail)); db.commit()


def repair_missing_outbox(db: Session, intent_id: str) -> ChainOutbox:
    """Repair one current-domain READY intent; never searches historical data."""
    intent = db.execute(
        select(ChainAnchorIntent).where(ChainAnchorIntent.id == intent_id).with_for_update()
    ).scalar_one_or_none()
    if not intent or intent.eligibility_status != "READY":
        raise RelayerError("INTENT_NOT_READY")
    if not CHAIN_V4_TARGET_CHAIN_ID or not CHAIN_V4_TARGET_CONTRACT_ADDRESS:
        raise RelayerError("REPAIR_TARGET_NOT_CONFIGURED")
    try:
        target_address = bytes.fromhex(CHAIN_V4_TARGET_CONTRACT_ADDRESS.removeprefix("0x"))
    except ValueError as exc:
        raise RelayerError("REPAIR_TARGET_NOT_CONFIGURED") from exc
    if (int(intent.domain_chain_id or 0) != int(CHAIN_V4_TARGET_CHAIN_ID)
            or bytes(intent.domain_verifying_contract or b"") != target_address):
        raise RelayerError("CHAIN_DOMAIN_MISMATCH", "intent is not in the current production domain")
    existing = db.query(ChainOutbox).filter_by(intent_id=intent_id).one_or_none()
    if existing:
        return existing
    outbox = ChainOutbox(id=str(uuid.uuid4()), intent_id=intent_id,
                         operation_type="ANCHOR_EVIDENCE_V4", status="PENDING", attempt_count=0)
    db.add(outbox)
    db.commit()
    return outbox


def reconcile_submitted(db: Session, outbox_id: str, lease_token: str,
                        target: TrustedTarget, quorum: RpcQuorum) -> None:
    """Rediscover a persisted transaction; no signing or nonce allocation."""
    outbox = _lease_check(db, outbox_id, lease_token)
    transaction = db.query(ChainTransaction).filter_by(outbox_id=outbox.id).one_or_none()
    if not transaction:
        raise RelayerError("SUBMITTED_TRANSACTION_MISSING")
    intent = db.get(ChainAnchorIntent, outbox.intent_id)
    expected = {
        "package_id_hash": intent.package_id_hash,
        "manifest_digest": intent.manifest_digest,
        "attestation_set_digest": intent.attestation_set_digest,
        "evidence_version": int(intent.evidence_version),
        "attestation_count": int(intent.attestation_count),
    }
    clients = quorum.identity(target)
    receipt, block, anchor = quorum.receipt_quorum(
        [client for client, _ in clients], transaction.tx_hash, target, expected)
    confirm(db, transaction.id, lease_token, receipt, block, anchor)


def reconcile_anchor_state(db: Session, outbox_id: str, lease_token: str,
                           target: TrustedTarget, quorum: RpcQuorum) -> str:
    """Reconcile trusted getAnchor state without inventing transaction provenance."""
    existing_outbox = db.get(ChainOutbox, outbox_id)
    if existing_outbox and existing_outbox.status == "CONFIRMED":
        return "CONFIRMED"
    outbox = _lease_check(db, outbox_id, lease_token)
    intent = db.get(ChainAnchorIntent, outbox.intent_id)
    if not intent:
        raise RelayerError("INTENT_NOT_FOUND")
    clients = quorum.identity(target)
    observed = quorum.anchor_quorum(
        [client for client, _ in clients], target, intent.package_id_hash
    )
    if observed is None:
        raise RelayerError("ANCHOR_ABSENT")
    expected = (
        intent.manifest_digest, intent.attestation_set_digest,
        int(intent.evidence_version), int(intent.attestation_count),
    )
    if tuple(observed[:4]) != expected:
        mark_anchor_conflict(db, intent.id, outbox.id)
        raise RelayerError("ANCHOR_CONFLICT")
    transaction = db.query(ChainTransaction).filter_by(outbox_id=outbox.id).one_or_none()
    receipt = db.query(ChainReceipt).filter_by(transaction_id=transaction.id).one_or_none() if transaction else None
    if not transaction or not receipt or bytes(receipt.tx_hash) != bytes(transaction.tx_hash):
        mark_manual_review(db, intent.id, "ANCHOR_PROVENANCE_UNRESOLVED",
                           "exact getAnchor exists without safe persisted transaction/receipt provenance")
        outbox = db.get(ChainOutbox, outbox.id)
        outbox.status = "MANUAL_REVIEW"
        outbox.last_error_code = "ANCHOR_PROVENANCE_UNRESOLVED"
        outbox.last_error_detail = "exact getAnchor exists without safe persisted transaction/receipt provenance"
        outbox.updated_at = _now()
        db.commit()
        raise RelayerError("ANCHOR_PROVENANCE_UNRESOLVED")
    existing_anchor = db.query(ChainAnchor).filter_by(intent_id=intent.id).one_or_none()
    if not existing_anchor:
        db.add(ChainAnchor(
            id=str(uuid.uuid4()), intent_id=intent.id, transaction_id=transaction.id,
            network_id=transaction.network_id, deployment_id=transaction.deployment_id,
            observed_manifest_digest=_raw32(observed[0]),
            observed_attestation_set_digest=_raw32(observed[1]),
            observed_attestation_count=int(observed[3]),
            observed_evidence_version=int(observed[2]),
        ))
    transaction.status = "CONFIRMED"
    outbox.status = "CONFIRMED"
    outbox.last_error_code = None
    outbox.last_error_detail = None
    outbox.updated_at = _now()
    db.commit()
    return "CONFIRMED"


def reconcile_signed(db: Session, outbox_id: str, lease_token: str,
                     target: TrustedTarget, quorum: RpcQuorum,
                     clients: Iterable[Web3]) -> bool:
    """Recover a SIGNED transaction before deciding whether to rebroadcast it."""
    outbox = _lease_check(db, outbox_id, lease_token)
    transaction = db.query(ChainTransaction).filter_by(outbox_id=outbox.id).one_or_none()
    if not transaction:
        raise RelayerError("SIGNED_TRANSACTION_MISSING")
    intent = db.get(ChainAnchorIntent, outbox.intent_id)
    expected = {
        "package_id_hash": intent.package_id_hash,
        "manifest_digest": intent.manifest_digest,
        "attestation_set_digest": intent.attestation_set_digest,
        "evidence_version": int(intent.evidence_version),
        "attestation_count": int(intent.attestation_count),
    }
    try:
        receipt, block, anchor = quorum.receipt_quorum(list(clients), transaction.tx_hash, target, expected)
    except RelayerError as exc:
        if exc.code != "RECEIPT_QUORUM_PENDING":
            raise
        return False
    confirm(db, transaction.id, lease_token, receipt, block, anchor)
    return True


def detect_nonce_divergence(db: Session, outbox_id: str, lease_token: str,
                            target: TrustedTarget, quorum: RpcQuorum,
                            clients: Iterable[Web3]) -> bool:
    """Resolve a nonce-too-low boundary using observed sender+nonce provenance."""
    outbox = _lease_check(db, outbox_id, lease_token)
    transaction = db.query(ChainTransaction).filter_by(outbox_id=outbox.id).one_or_none()
    if not transaction:
        raise RelayerError("SIGNED_TRANSACTION_MISSING")
    observed = quorum.nonce_observation(clients, target.sender, int(transaction.nonce))
    if observed and observed != "0x" + transaction.tx_hash.hex():
        mark_nonce_divergence(db, outbox.intent_id, outbox.id,
                              f"network tx {observed} consumed sender nonce {transaction.nonce}")
        return True
    return False


def mark_nonce_divergence(db: Session, intent_id: str, outbox_id: str,
                          detail: str = "sender and nonce are consumed by another transaction") -> None:
    outbox = db.get(ChainOutbox, outbox_id)
    if not outbox or outbox.intent_id != intent_id:
        raise RelayerError("OUTBOX_NOT_FOUND")
    outbox.status = "MANUAL_REVIEW"
    outbox.last_error_code = "NONCE_DIVERGENCE"
    outbox.last_error_detail = detail
    outbox.updated_at = _now()
    finding = db.query(ChainReconciliationFinding).filter_by(
        intent_id=intent_id, finding_code="NONCE_DIVERGENCE", status="OPEN"
    ).first()
    if not finding:
        db.add(ChainReconciliationFinding(
            id=str(uuid.uuid4()), intent_id=intent_id, finding_code="NONCE_DIVERGENCE",
            status="OPEN", detail=detail))
    db.commit()


def mark_anchor_conflict(db: Session, intent_id: str, outbox_id: str,
                         detail: str = "on-chain anchor differs from immutable intent") -> None:
    outbox = db.get(ChainOutbox, outbox_id)
    if not outbox or outbox.intent_id != intent_id:
        raise RelayerError("OUTBOX_NOT_FOUND")
    outbox.status = "CONFLICT"
    outbox.last_error_code = "ANCHOR_CONFLICT"
    outbox.last_error_detail = detail
    outbox.updated_at = _now()
    finding = db.query(ChainReconciliationFinding).filter_by(
        intent_id=intent_id, finding_code="ANCHOR_CONFLICT", status="OPEN"
    ).first()
    if not finding:
        db.add(ChainReconciliationFinding(
            id=str(uuid.uuid4()), intent_id=intent_id, finding_code="ANCHOR_CONFLICT",
            status="OPEN", detail=detail))
    db.commit()


def mark_manual_review(db: Session, intent_id: str | None, code: str, detail: str) -> None:
    """Record a reconciliation boundary even when no intent identity exists."""
    run = ChainReconciliationRun(id=str(uuid.uuid4()), status="MANUAL_REVIEW")
    db.add(run)
    db.flush()
    if intent_id:
        db.add(ChainReconciliationFinding(
            id=str(uuid.uuid4()), run_id=run.id, intent_id=intent_id,
            finding_code=code, status="OPEN", detail=detail))
    db.commit()


def repair_missing_intent(db: Session, package_id: str):
    """Rebuild one missing intent only from a complete current-domain closure."""
    try:
        from backend.evidence.chain_intent_service import ChainIntentError, _closure, _domain, create_anchor_intent_for_finalization
        import backend.evidence.chain_intent_service as intent_service
    except ModuleNotFoundError:
        from evidence.chain_intent_service import ChainIntentError, _closure, _domain, create_anchor_intent_for_finalization
        import evidence.chain_intent_service as intent_service
    package = db.query(EvidencePackage).filter_by(
        package_id=package_id).with_for_update().one_or_none()
    if not package:
        raise RelayerError("PACKAGE_NOT_FOUND")
    existing = db.query(ChainAnchorIntent).filter_by(package_id=package_id).one_or_none()
    if existing:
        return existing
    if package.status != "FINALIZED" or not CHAIN_V4_TARGET_CHAIN_ID or not CHAIN_V4_TARGET_CONTRACT_ADDRESS:
        mark_manual_review(db, None, "MISSING_INTENT_MANUAL_REVIEW", "package is not eligible for narrow intent repair")
        raise RelayerError("MANUAL_REVIEW")
    try:
        members = _closure(db, package)
        domains = {_domain(member.attestation) for member in members}
        target = bytes.fromhex(CHAIN_V4_TARGET_CONTRACT_ADDRESS.removeprefix("0x"))
        if domains != {(int(CHAIN_V4_TARGET_CHAIN_ID), target)}:
            raise ChainIntentError("closure domain is not the current production domain")
        if not intent_service.CHAIN_V4_INTENT_CREATION_ENABLED:
            raise ChainIntentError("intent creation feature is disabled")
        intent = create_anchor_intent_for_finalization(db, package)
        db.commit()
        return intent
    except Exception as exc:
        db.rollback()
        mark_manual_review(db, None, "MISSING_INTENT_MANUAL_REVIEW", str(exc))
        raise RelayerError("MANUAL_REVIEW", str(exc)) from exc


def load_relayer_account() -> Account:
    if not CHAIN_V4_RELAYER_KEY_FILE:
        raise RelayerError("RELAYER_KEY_NOT_CONFIGURED")
    return Account.from_key(Path(CHAIN_V4_RELAYER_KEY_FILE).read_text(encoding="ascii").strip())


def broadcast_persisted(web3: Web3, transaction: ChainTransaction) -> bytes:
    """Broadcast durable raw bytes without signing or allocating a nonce."""
    try:
        tx_hash = web3.eth.send_raw_transaction(transaction.raw_signed_transaction)
    except Exception as exc:
        detail = str(exc).lower()
        if "known" not in detail and "already" not in detail and "imported" not in detail:
            raise RelayerError("RPC_BROADCAST_FAILED", str(exc)) from exc
        return bytes(transaction.tx_hash)
    value = tx_hash if isinstance(tx_hash, bytes) else bytes.fromhex(str(tx_hash).removeprefix("0x"))
    if value != bytes(transaction.tx_hash):
        raise RelayerError("TX_HASH_MISMATCH")
    return value
