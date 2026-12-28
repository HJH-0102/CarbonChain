"""Focused P4-D reliability acceptance suite.

Run only with CARBONCHAIN_DATABASE_URL pointing at a disposable PostgreSQL
16.15 acceptance database. RPC cases use the real relayer quorum boundary and
controlled observations; no public fault-injection API is involved.
"""
from __future__ import annotations

import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

if os.getenv("CARBONCHAIN_DATABASE_URL", "").startswith("postgresql"):
    from sqlalchemy import text
    from database import SessionLocal
    from models import (
        ChainAnchor, ChainAnchorIntent, ChainContractDeployment, ChainNetwork,
        ChainOutbox, ChainReceipt, ChainReconciliationFinding, ChainReconciliationRun,
        ChainRelayerNonceState,
        ChainTransaction,
        EvidencePackage, EvidenceSchema, EvidenceSeries,
    )
    from relayer import (
        RelayerError, RpcQuorum, TrustedTarget, broadcast_persisted, claim_outbox,
        confirm, mark_anchor_conflict, mark_nonce_divergence, repair_missing_outbox,
        reconcile_anchor_state,
        repair_missing_intent, reconcile_submitted, sign_and_persist,
        detect_nonce_divergence,
    )
    import relayer
    import relayer_worker
else:
    pytestmark = pytest.mark.skip(reason="requires an isolated PostgreSQL acceptance URL")


UTC = timezone.utc
CURRENT_DOMAIN = bytes.fromhex("83421badccbb17c20c9a115151c3dda7d153b03d")


def _id(prefix: str) -> str:
    return str(uuid.uuid4())


def _intent(db, domain_chain_id=20261012, domain_address=CURRENT_DOMAIN):
    package_id = _id("package")
    schema_id = _id("schema")
    series_id = _id("series")
    db.add(EvidenceSchema(
        id=schema_id, schema_id=schema_id, schema_version="1",
        definition_json={}, schema_digest=os.urandom(32), status="ACTIVE",
    ))
    db.add(EvidenceSeries(
        series_id=series_id, subject_type="acceptance", subject_id=package_id,
        operation_id=_id("operation"), operation_type="acceptance",
    ))
    db.flush()
    db.add(EvidencePackage(
        package_id=package_id, series_id=series_id, evidence_version=1,
        evidence_schema_fk=schema_id, canonicalization_scheme="rfc8785-jcs-v1",
        merkle_scheme="cc-merkle-rfc6962-v1", manifest_json={},
        manifest_digest=os.urandom(32), status="PREPARED",
    ))
    db.flush()
    intent = ChainAnchorIntent(
        id=_id("intent"), package_id=package_id, package_id_hash=os.urandom(32),
        manifest_digest=os.urandom(32), attestation_set_digest=os.urandom(32),
        attestation_count=1, evidence_version=1, domain_chain_id=domain_chain_id,
        domain_verifying_contract=domain_address, eligibility_status="READY",
    )
    db.add(intent)
    db.flush()
    return intent


def test_crash_a_lease_expiry_reclaims_without_transaction():
    db = SessionLocal()
    try:
        intent = _intent(db)
        row = ChainOutbox(id=_id("outbox"), intent_id=intent.id,
                          operation_type="ANCHOR_EVIDENCE_V4", status="PENDING", attempt_count=0)
        db.add(row); db.commit()
        first = claim_outbox(db, lease_seconds=1)
        first_token = first.lease_token
        first.lease_until = datetime.now(UTC) - timedelta(seconds=1)
        db.commit()
        second = claim_outbox(db, lease_seconds=30)
        assert second.id == first.id and second.lease_token != first_token
        assert db.query(ChainTransaction).filter_by(outbox_id=row.id).count() == 0
    finally:
        db.rollback(); db.close()


def test_missing_outbox_repair_is_current_domain_and_idempotent():
    db = SessionLocal()
    try:
        relayer.CHAIN_V4_TARGET_CHAIN_ID = 20261012
        relayer.CHAIN_V4_TARGET_CONTRACT_ADDRESS = "0x" + CURRENT_DOMAIN.hex()
        intent = _intent(db)
        first = repair_missing_outbox(db, intent.id)
        second = repair_missing_outbox(db, intent.id)
        assert first.id == second.id
        assert db.query(ChainOutbox).filter_by(intent_id=intent.id).count() == 1
        old = _intent(db, domain_chain_id=1, domain_address=b"x" * 20)
        with pytest.raises(RelayerError, match="CHAIN_DOMAIN_MISMATCH"):
            repair_missing_outbox(db, old.id)
    finally:
        db.rollback(); db.close()


def test_divergence_and_anchor_conflict_findings_are_idempotent():
    db = SessionLocal()
    try:
        intent = _intent(db)
        outbox = ChainOutbox(id=_id("outbox"), intent_id=intent.id,
                             operation_type="ANCHOR_EVIDENCE_V4", status="SIGNED", attempt_count=1)
        db.add(outbox); db.commit()
        mark_nonce_divergence(db, intent.id, outbox.id)
        mark_nonce_divergence(db, intent.id, outbox.id)
        mark_anchor_conflict(db, intent.id, outbox.id)
        mark_anchor_conflict(db, intent.id, outbox.id)
        assert outbox.status == "CONFLICT"
        assert db.query(ChainReconciliationFinding).filter_by(
            intent_id=intent.id, finding_code="NONCE_DIVERGENCE").count() == 1
        assert db.query(ChainReconciliationFinding).filter_by(
            intent_id=intent.id, finding_code="ANCHOR_CONFLICT").count() == 1
    finally:
        db.rollback(); db.close()


class _FakeProvider:
    def __init__(self, validators, nonce_result=None):
        self.validators = validators
        self.nonce_result = nonce_result

    def make_request(self, method, _params):
        if method == "qbft_getValidatorsByBlockNumber":
            return {"result": list(self.validators)}
        if method == "eth_getTransactionBySenderAndNonce":
            return {"result": self.nonce_result}
        return {"result": None}


class _FakeEth:
    def __init__(self, observation, receipt=None, anchor=None, send_error=None):
        self.chain_id = observation["chain_id"]
        self._observation = observation
        self._receipt = receipt
        self._anchor = anchor
        self._send_error = send_error
        self.block_number = 77

    def get_block(self, number):
        if number == 0:
            return SimpleNamespace(hash=self._observation["genesis"])
        return SimpleNamespace(hash=self._observation.get("block_hash", b"b" * 32))

    def get_code(self, _address):
        return self._observation.get("code", b"code")

    def get_transaction_count(self, _sender, _tag):
        return self._observation.get("nonce", 0)

    def get_transaction_receipt(self, _tx_hash):
        if self._receipt is None:
            raise relayer.TransactionNotFound("missing")
        return self._receipt

    def contract(self, address=None, abi=None):
        anchor = self._anchor
        class Functions:
            def getAnchor(self, _package_hash):
                return SimpleNamespace(call=lambda: anchor)
        return SimpleNamespace(functions=Functions())

    def send_raw_transaction(self, _raw):
        if self._send_error:
            raise RuntimeError(self._send_error)
        return self._observation.get("tx_hash", b"t" * 32)


class _FakeWeb3:
    def __init__(self, observation, validators, receipt=None, anchor=None, send_error=None, nonce_result=None):
        self.provider = _FakeProvider(validators, nonce_result)
        self.eth = _FakeEth(observation, receipt, anchor, send_error)
        self.middleware_onion = SimpleNamespace(inject=lambda *_args, **_kwargs: None)


def _fake_quorum(*, wrong=None, block_hash=b"b" * 32, receipt=None, anchor=None, nonce_result=None):
    if not relayer.CHAIN_V4_VALIDATOR_ADDRESSES:
        relayer.CHAIN_V4_VALIDATOR_ADDRESSES = ("0x" + "11" * 20, "0x" + "22" * 20)
    validators = set(relayer.target_validators()) or {"0x" + "11" * 20, "0x" + "22" * 20}
    code = b"code"
    from web3 import Web3
    observations = []
    for index in range(4):
        observations.append({
            "chain_id": 20261012 if wrong != "chain" else 1,
            "genesis": b"g" * 32 if wrong != "genesis" else b"x" * 32,
            "code": b"" if wrong == "contract" else code,
            "block_hash": block_hash,
        })
    runtime = Web3.keccak(code).hex().removeprefix("0x")
    target = TrustedTarget("network", "deployment", 20261012, "0x" + "33" * 20,
                           "0x" + (b"g" * 32).hex(), "0x" + runtime, "0x" + "44" * 20)
    if wrong == "contract":
        target = TrustedTarget(target.network_id, target.deployment_id, target.chain_id,
                               "0x" + "55" * 20, target.genesis_hash, target.runtime_keccak, target.sender)
    if wrong == "codehash":
        target = TrustedTarget(target.network_id, target.deployment_id, target.chain_id,
                               target.contract_address, target.genesis_hash, "0x" + "aa" * 32, target.sender)
    if wrong == "validators":
        validators = {"0x" + "99" * 20}
    clients = [_FakeWeb3(item, validators, receipt, anchor, nonce_result=nonce_result) for item in observations]
    return RpcQuorum(("a", "b", "c", "d"), web3_factory=lambda url: clients[("a", "b", "c", "d").index(url)]), target


def test_skip_locked_claims_distinct_outboxes_in_real_postgresql():
    db = SessionLocal()
    try:
        for _ in range(2):
            intent = _intent(db)
            db.add(ChainOutbox(id=_id("outbox"), intent_id=intent.id,
                               operation_type="ANCHOR_EVIDENCE_V4", status="PENDING", attempt_count=0))
        db.commit()
    finally:
        db.close()

    def claim():
        session = SessionLocal()
        try:
            row = claim_outbox(session, lease_seconds=30)
            return row.id if row else None
        finally:
            session.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        claimed = [future.result() for future in (pool.submit(claim), pool.submit(claim))]
    assert len(set(claimed)) == 2


def test_nonce_allocator_serializes_same_sender_and_unique_constraint(monkeypatch):
    db = SessionLocal()
    sender = bytes.fromhex("44" * 20)
    network = ChainNetwork(id=_id("network"), network_key=_id("key"), chain_id=20261012,
                           consensus="QBFT", genesis_hash=b"g" * 32, status="ACTIVE")
    deployment = ChainContractDeployment(
        id=_id("deployment"), network_id=network.id, contract_name="CarbonPassportRegistryV4",
        contract_version="4.0.0-p4a", contract_address=b"3" * 20,
        source_sha256=b"s" * 32, abi_sha256=b"a" * 32, creation_bytecode_sha256=b"c" * 32,
        runtime_bytecode_sha256=b"r" * 32, creation_bytecode_keccak256=b"k" * 32,
        runtime_bytecode_keccak256=b"h" * 32, deploy_tx_hash=b"t" * 32,
        deploy_block_number=1, deploy_block_hash=b"b" * 32, governance_address=b"q" * 20, status="ACTIVE")
    db.add(network); db.flush(); db.add(deployment)
    intents = [_intent(db) for _ in range(2)]
    outboxes = []
    for intent in intents:
        row = ChainOutbox(id=_id("outbox"), intent_id=intent.id,
                          operation_type="ANCHOR_EVIDENCE_V4", status="PENDING", attempt_count=0)
        db.add(row); outboxes.append(row)
    db.add(ChainRelayerNonceState(network_id=network.id, sender_address=sender, next_nonce=7))
    db.commit()
    account = __import__("eth_account").Account.create()
    sender = bytes.fromhex(account.address[2:])
    state = db.get(ChainRelayerNonceState, (network.id, bytes.fromhex(account.address[2:])))
    if state is None:
        db.add(ChainRelayerNonceState(network_id=network.id, sender_address=bytes.fromhex(account.address[2:]), next_nonce=7))
        db.commit()
    target = TrustedTarget(network.id, deployment.id, 20261012, "0x" + "33" * 20,
                           "0x" + (b"g" * 32).hex(), "0x" + "h" * 32, account.address)
    claimed = [claim_outbox(db, lease_seconds=60), claim_outbox(db, lease_seconds=60)]
    rows = [(row.id, row.lease_token) for row in claimed]
    db.close()

    class FakeContract:
        class functions:
            @staticmethod
            def anchorEvidence(*_args):
                return SimpleNamespace(_encode_transaction_data=lambda: "0x1234")
    monkeypatch.setattr(relayer, "load_abi", lambda: [])
    monkeypatch.setattr(relayer, "Web3", lambda: SimpleNamespace(eth=SimpleNamespace(contract=lambda **_kwargs: FakeContract())))

    def sign(row):
        session = SessionLocal()
        try:
            tx = sign_and_persist(session, row[0], row[1], target, account)
            session.commit()
            return int(tx.nonce)
        finally:
            session.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        nonces = sorted(future.result() for future in (pool.submit(sign, row) for row in rows))
    assert nonces == [7, 8]


def test_signed_crash_reclaims_same_transaction_without_resigning(monkeypatch):
    db = SessionLocal()
    try:
        intent = _intent(db)
        row = ChainOutbox(id=_id("outbox"), intent_id=intent.id,
                          operation_type="ANCHOR_EVIDENCE_V4", status="PENDING", attempt_count=0)
        db.add(row); db.commit(); claimed = claim_outbox(db, lease_seconds=1)
        from eth_account import Account
        account = Account.create()
        network = ChainNetwork(id=_id("network"), network_key=_id("key"), chain_id=20261012,
                               consensus="QBFT", genesis_hash=b"g" * 32, status="ACTIVE")
        deployment = ChainContractDeployment(
            id=_id("deployment"), network_id=network.id, contract_name="V4", contract_version="1",
            contract_address=b"3" * 20, source_sha256=b"s" * 32, abi_sha256=b"a" * 32,
            creation_bytecode_sha256=b"c" * 32, runtime_bytecode_sha256=b"r" * 32,
            creation_bytecode_keccak256=b"k" * 32, runtime_bytecode_keccak256=b"h" * 32,
            deploy_tx_hash=b"t" * 32, deploy_block_number=1, deploy_block_hash=b"b" * 32,
            governance_address=b"q" * 20, status="ACTIVE")
        db.add(network); db.flush(); db.add(deployment); db.add(ChainRelayerNonceState(network_id=network.id, sender_address=bytes.fromhex(account.address[2:]), next_nonce=3)); db.commit()
        target = TrustedTarget(network.id, deployment.id, 20261012, "0x" + "33" * 20, "0x" + (b"g" * 32).hex(), "0x" + "h" * 32, account.address)
        class FakeContract:
            class functions:
                @staticmethod
                def anchorEvidence(*_args): return SimpleNamespace(_encode_transaction_data=lambda: "0x1234")
        monkeypatch.setattr(relayer, "load_abi", lambda: [])
        monkeypatch.setattr(relayer, "Web3", lambda: SimpleNamespace(eth=SimpleNamespace(contract=lambda **_kwargs: FakeContract())))
        tx1 = sign_and_persist(db, claimed.id, claimed.lease_token, target, account); db.commit()
        claimed.lease_until = datetime.now(UTC) - timedelta(seconds=1); db.commit()
        reclaimed = claim_outbox(db, lease_seconds=30)
        tx2 = sign_and_persist(db, reclaimed.id, reclaimed.lease_token, target, account)
        assert tx2.id == tx1.id and tx2.nonce == tx1.nonce and tx2.raw_signed_transaction == tx1.raw_signed_transaction
        assert db.query(ChainTransaction).filter_by(outbox_id=claimed.id).count() == 1
    finally:
        db.rollback(); db.close()


def test_broadcast_recovery_and_already_known_reuse_same_hash():
    tx = SimpleNamespace(raw_signed_transaction=b"raw", tx_hash=b"t" * 32)
    web3 = SimpleNamespace(eth=SimpleNamespace(send_raw_transaction=lambda _raw: b"t" * 32))
    assert broadcast_persisted(web3, tx) == b"t" * 32
    known = SimpleNamespace(eth=SimpleNamespace(send_raw_transaction=lambda _raw: (_ for _ in ()).throw(RuntimeError("already known"))))
    assert broadcast_persisted(known, tx) == b"t" * 32
    imported = SimpleNamespace(eth=SimpleNamespace(send_raw_transaction=lambda _raw: (_ for _ in ()).throw(RuntimeError("transaction already imported"))))
    assert broadcast_persisted(imported, tx) == b"t" * 32


@pytest.mark.parametrize("error_code", ["RPC_BROADCAST_FAILED", "RPC_UNAVAILABLE"])
def test_retryable_rpc_failures_use_retry_wait_and_bounded_backoff(error_code):
    db = SessionLocal()
    try:
        intent = _intent(db)
        row = ChainOutbox(id=_id("outbox"), intent_id=intent.id,
                          operation_type="ANCHOR_EVIDENCE_V4", status="LEASED", attempt_count=3,
                          lease_until=datetime.now(UTC) + timedelta(minutes=1))
        db.add(row); db.commit(); relayer_worker._failure(db, row, error_code, error_code)
        assert row.status == "RETRY_WAIT"
        assert relayer._as_utc(row.next_attempt_at) > datetime.now(UTC)
        assert relayer._as_utc(row.next_attempt_at) < datetime.now(UTC) + timedelta(seconds=20)
    finally:
        db.rollback(); db.close()


@pytest.mark.parametrize("wrong", ["chain", "genesis", "contract", "codehash", "validators"])
def test_wrong_identity_fails_closed_before_delivery(wrong):
    quorum, target = _fake_quorum(wrong=wrong)
    with pytest.raises(RelayerError) as exc:
        quorum.identity(target)
    assert exc.value.code in {"CHAIN_DOMAIN_MISMATCH", "CHAIN_INTEGRITY_FAULT"}


def test_block_hash_disagreement_fails_closed():
    from web3 import Web3
    receipt = SimpleNamespace(transactionHash=b"t" * 32, blockNumber=77, status=1, gasUsed=1)
    anchor = (b"m" * 32, b"a" * 32, 1, 1)
    quorum, target = _fake_quorum(receipt=receipt, anchor=anchor)
    clients = []
    for index, (_url, client) in enumerate(quorum.clients):
        if index in {2, 3}:
            client.eth._observation["block_hash"] = b"z" * 32
        clients.append(client)
    clients = quorum.identity(target)
    expected = {"package_id_hash": b"p" * 32, "manifest_digest": b"m" * 32,
                "attestation_set_digest": b"a" * 32, "evidence_version": 1, "attestation_count": 1}
    with pytest.raises(RelayerError, match="CHAIN_INTEGRITY_FAULT"):
        quorum.receipt_quorum([client for client, _ in clients], b"t" * 32, target, expected)


def test_receipt_zero_and_conflicting_anchor_are_terminal():
    receipt = SimpleNamespace(transactionHash=b"t" * 32, blockNumber=77, status=0, gasUsed=1)
    expected = {"package_id_hash": b"p" * 32, "manifest_digest": b"m" * 32,
                "attestation_set_digest": b"a" * 32, "evidence_version": 1, "attestation_count": 1}
    quorum, target = _fake_quorum(receipt=receipt, anchor=(b"m" * 32, b"a" * 32, 1, 1))
    clients = [client for client, _ in quorum.identity(target)]
    with pytest.raises(RelayerError, match="RECEIPT_REVERTED"):
        quorum.receipt_quorum(clients, b"t" * 32, target, expected)
    quorum, target = _fake_quorum(receipt=receipt, anchor=(b"x" * 32, b"a" * 32, 1, 1))
    clients = [client for client, _ in quorum.identity(target)]
    with pytest.raises(RelayerError, match="ANCHOR_CONFLICT"):
        quorum.receipt_quorum(clients, b"t" * 32, target, expected)


def test_one_trusted_rpc_down_still_confirms_with_three_of_four():
    receipt = SimpleNamespace(transactionHash=b"t" * 32, blockNumber=77, status=1, gasUsed=1)
    anchor = (b"m" * 32, b"a" * 32, 1, 1)
    quorum, target = _fake_quorum(receipt=receipt, anchor=anchor)
    class DownEth:
        @property
        def chain_id(self): raise RuntimeError("rpc unavailable")
    quorum.clients[0] = ("down", SimpleNamespace(eth=DownEth(), middleware_onion=SimpleNamespace()))
    clients = quorum.identity(target)
    assert len(clients) == 3
    expected = {"package_id_hash": b"p" * 32, "manifest_digest": b"m" * 32,
                "attestation_set_digest": b"a" * 32, "evidence_version": 1, "attestation_count": 1}
    result = quorum.receipt_quorum([client for client, _ in clients], b"t" * 32, target, expected)
    assert int(result[0].status) == 1


def _chain_fixture(db, intent, status="SUBMITTED"):
    from eth_account import Account
    account = Account.create()
    network = ChainNetwork(id=_id("network"), network_key=_id("key"), chain_id=20261012,
                           consensus="QBFT", genesis_hash=b"g" * 32, status="ACTIVE")
    deployment = ChainContractDeployment(
        id=_id("deployment"), network_id=network.id, contract_name="V4", contract_version="1",
        contract_address=b"3" * 20, source_sha256=b"s" * 32, abi_sha256=b"a" * 32,
        creation_bytecode_sha256=b"c" * 32, runtime_bytecode_sha256=b"r" * 32,
        creation_bytecode_keccak256=b"k" * 32, runtime_bytecode_keccak256=b"h" * 32,
        deploy_tx_hash=b"t" * 32, deploy_block_number=1, deploy_block_hash=b"b" * 32,
        governance_address=b"q" * 20, status="ACTIVE")
    db.add(network); db.flush(); db.add(deployment)
    outbox = ChainOutbox(id=_id("outbox"), intent_id=intent.id,
                         operation_type="ANCHOR_EVIDENCE_V4", status="LEASED", attempt_count=1,
                         lease_token="lease", lease_until=datetime.now(UTC) + timedelta(minutes=5))
    tx = ChainTransaction(id=_id("tx"), outbox_id=outbox.id, network_id=network.id,
                          deployment_id=deployment.id, sender_address=bytes.fromhex(account.address[2:]),
                          nonce=4, transaction_type="EIP155_LEGACY", gas_limit=250000, gas_price=0,
                          raw_signed_transaction=b"raw", tx_hash=os.urandom(32), status=status)
    db.add_all([outbox, tx]); db.commit()
    target = TrustedTarget(network.id, deployment.id, 20261012, "0x" + "33" * 20,
                           "0x" + (b"g" * 32).hex(), "0x" + "h" * 32, account.address)
    return outbox, tx, target


def _close_unrelated_delivery_candidates(db):
    """Keep worker integration fixtures isolated when one DB runs all cases."""
    candidates = db.query(ChainOutbox).filter(
        ChainOutbox.status.in_(("PENDING", "RETRY_WAIT", "LEASED", "SIGNED", "SUBMITTED"))
    ).all()
    for candidate in candidates:
        candidate.status = "CONFIRMED"
    db.flush()


def test_lost_receipt_reconciles_and_exact_anchor_is_idempotent():
    db = SessionLocal()
    try:
        intent = _intent(db)
        outbox, tx, target = _chain_fixture(db, intent)
        class Receipt(dict):
            __getattr__ = dict.__getitem__
        receipt = Receipt(transactionHash=b"t" * 32, blockNumber=77, status=1, gasUsed=1)
        anchor = (intent.manifest_digest, intent.attestation_set_digest, 1, 1)
        quorum, fake_target = _fake_quorum(receipt=receipt, anchor=anchor)
        target = TrustedTarget(target.network_id, target.deployment_id, fake_target.chain_id,
                               fake_target.contract_address, fake_target.genesis_hash,
                               fake_target.runtime_keccak, target.sender)
        reconcile_submitted(db, outbox.id, outbox.lease_token, target, quorum)
        db.refresh(tx); db.refresh(outbox)
        assert tx.status == "CONFIRMED" and outbox.status == "CONFIRMED"
        assert db.query(ChainReceipt).filter_by(transaction_id=tx.id).count() == 1
        assert db.query(ChainAnchor).filter_by(transaction_id=tx.id).count() == 1
        confirm(db, tx.id, outbox.lease_token, receipt,
                SimpleNamespace(hash=b"b" * 32), anchor)
        assert db.query(ChainReceipt).filter_by(transaction_id=tx.id).count() == 1
        assert db.query(ChainAnchor).filter_by(transaction_id=tx.id).count() == 1
    finally:
        db.rollback(); db.close()


def test_c16_31_exact_anchor_reconciliation_cases():
    from types import SimpleNamespace
    def setup(conflict=False):
        db = SessionLocal(); intent = _intent(db)
        outbox = ChainOutbox(id=_id("outbox"), intent_id=intent.id,
                             operation_type="ANCHOR_EVIDENCE_V4", status="LEASED",
                             lease_token="lease", lease_until=datetime.now(UTC) + timedelta(minutes=5))
        db.add(outbox); db.flush()
        anchor = ((b"x" if conflict else intent.manifest_digest),
                   intent.attestation_set_digest, 1, 1)
        quorum, target = _fake_quorum(anchor=anchor)
        return db, intent, outbox, target, quorum

    db, intent, outbox, target, quorum = setup()
    from eth_account import Account
    account = Account.create()
    network = ChainNetwork(id=_id("network"), network_key=_id("key"), chain_id=20261012,
                           consensus="QBFT", genesis_hash=b"g" * 32, status="ACTIVE")
    deployment = ChainContractDeployment(
        id=_id("deployment"), network_id=network.id, contract_name="V4", contract_version="4",
        contract_address=b"3" * 20, source_sha256=b"s" * 32, abi_sha256=b"a" * 32,
        creation_bytecode_sha256=b"c" * 32, runtime_bytecode_sha256=b"r" * 32,
        creation_bytecode_keccak256=b"k" * 32, runtime_bytecode_keccak256=b"h" * 32,
        deploy_tx_hash=b"d" * 32, deploy_block_number=1, deploy_block_hash=b"b" * 32,
        governance_address=b"q" * 20, status="ACTIVE")
    db.add(network); db.flush(); db.add(deployment); db.flush()
    tx = ChainTransaction(id=_id("tx"), outbox_id=outbox.id, network_id=network.id,
                          deployment_id=deployment.id, sender_address=bytes.fromhex(account.address[2:]),
                          nonce=1, transaction_type="EIP155_LEGACY", gas_limit=21000, gas_price=0,
                          raw_signed_transaction=b"raw", tx_hash=b"t" * 32, status="SUBMITTED")
    db.add(tx); db.flush()
    db.add(ChainReceipt(id=_id("receipt"), transaction_id=tx.id, tx_hash=tx.tx_hash,
                        receipt_status=1, block_number=1, block_hash=b"b" * 32,
                        gas_used=1, raw_receipt={"status": 1})); db.commit()
    target = TrustedTarget(network.id, deployment.id, 20261012, target.contract_address,
                           target.genesis_hash, target.runtime_keccak, account.address)
    assert reconcile_anchor_state(db, outbox.id, outbox.lease_token, target, quorum) == "CONFIRMED", "safe first"
    assert reconcile_anchor_state(db, outbox.id, outbox.lease_token, target, quorum) == "CONFIRMED", "safe idempotent"
    assert db.query(ChainTransaction).filter_by(outbox_id=outbox.id).count() == 1, "safe tx count"
    db.close()

    db, intent, outbox, target, quorum = setup()
    with pytest.raises(RelayerError, match="ANCHOR_PROVENANCE_UNRESOLVED"):
        reconcile_anchor_state(db, outbox.id, outbox.lease_token, target, quorum)
    db.refresh(outbox)
    assert outbox.status == "MANUAL_REVIEW", "no provenance status"
    assert outbox.last_error_code == "ANCHOR_PROVENANCE_UNRESOLVED", "no provenance code"
    assert db.query(ChainTransaction).filter_by(outbox_id=outbox.id).count() == 0, "no provenance tx"
    assert db.query(ChainReceipt).join(
        ChainTransaction, ChainReceipt.transaction_id == ChainTransaction.id
    ).filter(ChainTransaction.outbox_id == outbox.id).count() == 0, "no provenance receipt"
    db.close()

    db, intent, outbox, target, quorum = setup(conflict=True)
    with pytest.raises(RelayerError, match="ANCHOR_CONFLICT"):
        reconcile_anchor_state(db, outbox.id, outbox.lease_token, target, quorum)
    assert outbox.status == "CONFLICT", "conflict status"
    assert db.query(ChainReconciliationFinding).filter_by(
        intent_id=intent.id, finding_code="ANCHOR_CONFLICT", status="OPEN").count() == 1
    assert db.query(ChainTransaction).filter_by(outbox_id=outbox.id).count() == 0, "conflict tx"
    db.close()


def test_chain_outage_keeps_finalized_evidence_and_retryable_outbox():
    db = SessionLocal()
    try:
        intent = _intent(db)
        package = db.get(EvidencePackage, intent.package_id)
        # This fixture models a package finalized by the already-accepted TX2
        # path; the reliability assertion is that worker failure never mutates it.
        db.execute(text("ALTER TABLE evidence_packages DISABLE TRIGGER release_evidence_package_guard"))
        package.status = "FINALIZED"
        package.finalized_at = datetime.now(UTC)
        db.flush()
        db.execute(text("ALTER TABLE evidence_packages ENABLE TRIGGER release_evidence_package_guard"))
        outbox = ChainOutbox(id=_id("outbox"), intent_id=intent.id,
                             operation_type="ANCHOR_EVIDENCE_V4", status="LEASED", attempt_count=1,
                             lease_until=datetime.now(UTC) + timedelta(minutes=1))
        db.add(outbox); db.commit()
        relayer_worker._failure(db, outbox, "RPC_UNAVAILABLE", "all trusted RPCs unavailable")
        db.refresh(package); db.refresh(outbox)
        assert package.status == "FINALIZED"
        assert outbox.status == "RETRY_WAIT", f"status={outbox.status} error={outbox.last_error_code} candidates={db.query(ChainOutbox).count()}"
    finally:
        db.rollback(); db.close()


def test_real_worker_rpc_outage_is_retryable_and_preserves_finalized_package(monkeypatch):
    from eth_account import Account
    db = SessionLocal()
    try:
        intent = _intent(db)
        intent_id = intent.id
        package_id = intent.package_id
        package = db.get(EvidencePackage, package_id)
        db.execute(text("ALTER TABLE evidence_packages DISABLE TRIGGER release_evidence_package_guard"))
        package.status = "FINALIZED"; package.finalized_at = datetime.now(UTC); db.flush()
        db.execute(text("ALTER TABLE evidence_packages ENABLE TRIGGER release_evidence_package_guard"))
        _close_unrelated_delivery_candidates(db)
        db.add(ChainOutbox(id=_id("outbox"), intent_id=intent.id,
                           operation_type="ANCHOR_EVIDENCE_V4", status="PENDING", attempt_count=0))
        db.commit()
    finally:
        db.close()

    account = Account.create()
    target = TrustedTarget("network", "deployment", 20261012, "0x" + "33" * 20,
                           "0x" + (b"g" * 32).hex(), "0x" + "h" * 32, account.address)
    class DownQuorum:
        def __init__(self, _urls): pass
        def identity(self, _target): raise RelayerError("RPC_UNAVAILABLE", "all endpoints down")
    monkeypatch.setattr(relayer_worker, "load_relayer_account", lambda: account)
    monkeypatch.setattr(relayer_worker, "resolve_target", lambda _db, _sender: target)
    monkeypatch.setattr(relayer_worker, "RpcQuorum", DownQuorum)
    assert relayer_worker.deliver_once() is False
    db = SessionLocal()
    try:
        package = db.get(EvidencePackage, package_id)
        outbox = db.query(ChainOutbox).filter_by(intent_id=intent_id).one()
        assert package.status == "FINALIZED"
        assert outbox.status == "RETRY_WAIT", f"status={outbox.status} error={outbox.last_error_code} candidates={db.query(ChainOutbox).count()}"
        assert outbox.last_error_code == "RPC_UNAVAILABLE"
    finally:
        db.close()


def test_real_worker_mined_signed_recovery_checks_receipt_before_broadcast(monkeypatch):
    from eth_account import Account
    db = SessionLocal()
    try:
        _close_unrelated_delivery_candidates(db)
        intent = _intent(db)
        outbox, tx, db_target = _chain_fixture(db, intent, status="SIGNED")
        outbox_id, tx_id = outbox.id, tx.id
        outbox.lease_until = datetime.now(UTC) - timedelta(seconds=1)
        db.commit()
        class Receipt(dict):
            __getattr__ = dict.__getitem__
        receipt = Receipt(transactionHash=b"t" * 32, blockNumber=77, status=1, gasUsed=1)
        anchor = (intent.manifest_digest, intent.attestation_set_digest, 1, 1)
        quorum, fake_target = _fake_quorum(receipt=receipt, anchor=anchor)
        target = TrustedTarget(db_target.network_id, db_target.deployment_id, fake_target.chain_id,
                               fake_target.contract_address, fake_target.genesis_hash,
                               fake_target.runtime_keccak, db_target.sender)
        account = Account.create()
    finally:
        db.close()
    broadcasts = []
    monkeypatch.setattr(relayer_worker, "load_relayer_account", lambda: account)
    monkeypatch.setattr(relayer_worker, "resolve_target", lambda _db, _sender: target)
    monkeypatch.setattr(relayer_worker, "RpcQuorum", lambda _urls: quorum)
    monkeypatch.setattr(relayer_worker, "broadcast_persisted", lambda _web3, transaction: broadcasts.append(transaction.raw_signed_transaction))
    assert relayer_worker.deliver_once() is True, "worker did not recover the persisted signed transaction"
    assert broadcasts == []
    db = SessionLocal()
    try:
        recovered = db.get(ChainTransaction, tx_id)
        assert recovered.status == "CONFIRMED"
        assert db.query(ChainTransaction).filter_by(outbox_id=outbox_id).count() == 1
    finally:
        db.close()


def test_real_nonce_divergence_observation_marks_manual_review():
    db = SessionLocal()
    try:
        intent = _intent(db)
        outbox, tx, db_target = _chain_fixture(db, intent, status="SIGNED")
        from web3 import Web3
        quorum, fake_target = _fake_quorum(nonce_result={"hash": "0x" + "b" * 64})
        target = TrustedTarget(db_target.network_id, db_target.deployment_id, fake_target.chain_id,
                               fake_target.contract_address, fake_target.genesis_hash,
                               fake_target.runtime_keccak, db_target.sender)
        clients = [client for client, _ in quorum.identity(target)]
        assert detect_nonce_divergence(db, outbox.id, outbox.lease_token, target, quorum, clients) is True
        db.refresh(outbox)
        assert outbox.status == "MANUAL_REVIEW"
        assert db.query(ChainReconciliationFinding).filter_by(
            intent_id=intent.id, finding_code="NONCE_DIVERGENCE", status="OPEN").count() == 1
        assert db.query(ChainRelayerNonceState).filter_by(network_id=db_target.network_id).count() == 0
        db.commit()
    finally:
        db.rollback(); db.close()


def test_missing_intent_reconciliation_current_wrong_and_incomplete_are_bounded():
    import test_phase4_p4b_acceptance as p4b
    import backend.evidence.chain_intent_service as service
    service.CHAIN_V4_TARGET_CHAIN_ID = 20261012
    service.CHAIN_V4_TARGET_CONTRACT_ADDRESS = "0x" + CURRENT_DOMAIN.hex()
    relayer.CHAIN_V4_TARGET_CHAIN_ID = 20261012
    relayer.CHAIN_V4_TARGET_CONTRACT_ADDRESS = "0x" + CURRENT_DOMAIN.hex()

    db = SessionLocal(); current_id, _reqs, snapshots, signatures = p4b._fixture(
        db, domain_address="0x" + CURRENT_DOMAIN.hex()); db.close()
    service.CHAIN_V4_INTENT_CREATION_ENABLED = False
    p4b._accept(current_id, snapshots[0], signatures[0])
    service.CHAIN_V4_INTENT_CREATION_ENABLED = True
    db = SessionLocal(); current = repair_missing_intent(db, current_id); second = repair_missing_intent(db, current_id)
    assert current.id == second.id
    assert db.query(ChainOutbox).filter_by(intent_id=current.id).count() == 1
    db.close()

    db = SessionLocal(); wrong_id, _reqs, snapshots, signatures = p4b._fixture(db, domain_chain=1, domain_address="0x" + CURRENT_DOMAIN.hex()); db.close()
    service.CHAIN_V4_INTENT_CREATION_ENABLED = False
    p4b._accept(wrong_id, snapshots[0], signatures[0])
    service.CHAIN_V4_INTENT_CREATION_ENABLED = True
    db = SessionLocal()
    with pytest.raises(RelayerError, match="MANUAL_REVIEW"):
        repair_missing_intent(db, wrong_id)
    assert db.query(ChainReconciliationRun).filter_by(status="MANUAL_REVIEW").count() >= 1
    db.close()

    db = SessionLocal(); incomplete_id, reqs, snapshots, signatures = p4b._fixture(
        db, count=2, domain_address="0x" + CURRENT_DOMAIN.hex()); db.close()
    service.CHAIN_V4_INTENT_CREATION_ENABLED = False
    p4b._accept(incomplete_id, snapshots[0], signatures[0])
    db = SessionLocal()
    db.execute(text("ALTER TABLE evidence_packages DISABLE TRIGGER release_evidence_package_guard"))
    package = db.get(EvidencePackage, incomplete_id)
    package.status = "FINALIZED"; package.finalized_at = datetime.now(UTC)
    db.commit()
    db.execute(text("ALTER TABLE evidence_packages ENABLE TRIGGER release_evidence_package_guard"))
    db.close()
    service.CHAIN_V4_INTENT_CREATION_ENABLED = True
    db = SessionLocal()
    with pytest.raises(RelayerError, match="MANUAL_REVIEW"):
        repair_missing_intent(db, incomplete_id)
    assert db.query(ChainAnchorIntent).filter_by(package_id=incomplete_id).count() == 0
    assert db.query(ChainReconciliationRun).filter_by(status="MANUAL_REVIEW").count() >= 1
    db.close()

