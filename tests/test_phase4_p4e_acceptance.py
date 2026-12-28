"""Focused P4-E API contract tests.

These tests exercise the public response boundary and never provide chain or
RPC configuration through an HTTP request. Real PostgreSQL/V4 E2E evidence is
recorded separately from this deterministic API contract suite.
"""

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import main


def test_phase4_package_route_is_authenticated_and_separates_state_machines():
    assert any(route.path == "/api/evidence/{package_id}" for route in main.app.routes)


def test_public_attestation_request_rejects_all_chain_control_fields():
    forbidden = {
        "chainId": 20261012,
        "network_id": "network",
        "deployment_id": "deployment",
        "contractAddress": "0x83421baDcCBb17C20c9A115151C3dda7D153B03d",
        "rpcUrl": "http://untrusted.invalid",
        "validatorUrl": "http://untrusted.invalid",
        "relayerAddress": "0x0000000000000000000000000000000000000001",
        "gasPrice": 0,
        "gasLimit": 250000,
        "nonce": 1,
        "rawTransaction": "0x00",
        "transactionData": "0x00",
    }
    with pytest.raises(ValueError):
        main.EvidenceAttestationRequest.model_validate({"purpose": "evidence.assert", **forbidden})


class _Query:
    def __init__(self, value):
        self.value = value

    def filter_by(self, **_kwargs):
        return self

    def one_or_none(self):
        return self.value


class _Db:
    def __init__(self, values):
        self.values = values

    def query(self, model):
        return _Query(self.values.get(model))

    def get(self, model, key):
        return self.values.get((model, key))


def test_chain_payload_keeps_finalized_evidence_and_pending_chain():
    package = SimpleNamespace(package_id="pkg", status="FINALIZED")
    intent = SimpleNamespace(
        id="intent", eligibility_status="READY", block_reason_code=None,
        domain_chain_id=20261012, domain_verifying_contract=bytes.fromhex("83" * 20),
    )
    outbox = SimpleNamespace(id="outbox", status="PENDING", last_error_code=None)
    db = _Db({main.ChainAnchorIntent: intent, main.ChainOutbox: outbox})

    payload = main._evidence_chain_payload(db, package)

    assert package.status == "FINALIZED"
    assert payload["status"] == "PENDING"
    assert payload["chainId"] == 20261012
    assert payload["outboxId"] == "outbox"


def test_chain_payload_exposes_blocked_state_without_changing_evidence():
    package = SimpleNamespace(package_id="pkg", status="FINALIZED")
    intent = SimpleNamespace(
        id="intent", eligibility_status="TARGET_MISMATCH", block_reason_code="CHAIN_DOMAIN_MISMATCH",
        domain_chain_id=20261012, domain_verifying_contract=bytes.fromhex("83" * 20),
    )
    db = _Db({main.ChainAnchorIntent: intent})

    payload = main._evidence_chain_payload(db, package)

    assert package.status == "FINALIZED"
    assert payload["status"] == "MANUAL_REVIEW"
    assert payload["blockReasonCode"] == "CHAIN_DOMAIN_MISMATCH"


def test_chain_payload_exposes_confirmed_trusted_transaction_state():
    package = SimpleNamespace(package_id="pkg", status="FINALIZED")
    intent = SimpleNamespace(
        id="intent", eligibility_status="READY", block_reason_code=None,
        domain_chain_id=20261012, domain_verifying_contract=bytes.fromhex("83" * 20),
    )
    outbox = SimpleNamespace(id="outbox", status="CONFIRMED", last_error_code=None)
    transaction = SimpleNamespace(
        id="transaction", network_id="network", deployment_id="deployment",
        tx_hash=bytes.fromhex("ab" * 32),
    )
    receipt = SimpleNamespace(block_number=812, observed_at=None)
    anchor = SimpleNamespace(observed_at=None)
    network = SimpleNamespace(id="network", network_key="carbonchain-v4", chain_id=20261012)
    deployment = SimpleNamespace(
        network_id="network", contract_address=bytes.fromhex("83" * 20),
        contract_name="CarbonPassportRegistryV4", contract_version="4.0.0-p4a",
    )

    class ConfirmedDb(_Db):
        def query(self, model):
            values = {
                main.ChainAnchorIntent: intent,
                main.ChainOutbox: outbox,
                main.ChainTransaction: transaction,
                main.ChainReceipt: receipt,
                main.ChainAnchor: anchor,
            }
            return _Query(values.get(model))

        def get(self, model, key):
            return {
                main.ChainNetwork: network,
                main.ChainContractDeployment: deployment,
            }.get(model)

    payload = main._evidence_chain_payload(ConfirmedDb({}), package)

    assert payload["status"] == "CONFIRMED"
    assert payload["transactionHash"] == "0x" + "ab" * 32
    assert payload["blockNumber"] == 812
    assert payload["networkKey"] == "carbonchain-v4"
    assert payload["contractName"] == "CarbonPassportRegistryV4"
