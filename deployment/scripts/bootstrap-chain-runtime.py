"""Persist the public trusted V4 target required by the relayer."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from database import SessionLocal  # noqa: E402
from models import ChainContractDeployment, ChainNetwork  # noqa: E402


def raw_hex(value: str, size: int) -> bytes:
    raw = bytes.fromhex(value.removeprefix("0x"))
    if len(raw) != size:
        raise ValueError(f"expected {size}-byte hexadecimal value")
    return raw


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rpc", required=True)
    parser.add_argument("--identities", type=Path,
                        default=Path(".runtime/deployment-identities.json"))
    parser.add_argument("--manifest", type=Path,
                        default=Path("contracts/build/v4/artifact-manifest.json"))
    parser.add_argument("--network-id", default="carbonchain-v4")
    parser.add_argument("--deployment-id", default="carbonchain-v4-current")
    args = parser.parse_args()

    identities = json.loads(args.identities.read_text(encoding="utf-8"))
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    web3 = Web3(Web3.HTTPProvider(args.rpc, request_kwargs={"timeout": 10}))
    web3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
    if not web3.is_connected() or web3.eth.chain_id != identities["chainId"]:
        raise SystemExit("RPC identity does not match deployment identities")
    registry = identities["registry"]
    receipt = web3.eth.get_transaction_receipt("0x" + registry["deployTransaction"].removeprefix("0x"))
    if receipt.status != 1 or Web3.to_checksum_address(receipt.contractAddress) != Web3.to_checksum_address(registry["address"]):
        raise SystemExit("registry deployment receipt mismatch")
    genesis_hash = bytes(web3.eth.get_block(0).hash)
    block_hash = bytes(web3.eth.get_block(receipt.blockNumber).hash)

    network = ChainNetwork(
        id=args.network_id, network_key=args.network_id,
        chain_id=identities["chainId"], consensus="QBFT",
        genesis_hash=genesis_hash, status="ACTIVE")
    deployment = ChainContractDeployment(
        id=args.deployment_id, network_id=args.network_id,
        contract_name=manifest["contract"], contract_version=manifest["semantic_version"],
        contract_address=raw_hex(registry["address"], 20),
        source_sha256=raw_hex(manifest["source_sha256"], 32),
        abi_sha256=raw_hex(manifest["abi_sha256"], 32),
        creation_bytecode_sha256=raw_hex(manifest["creation_bytecode_sha256"], 32),
        runtime_bytecode_sha256=raw_hex(manifest["runtime_bytecode_sha256"], 32),
        creation_bytecode_keccak256=raw_hex(manifest["creationBytecodeKeccak256"], 32),
        runtime_bytecode_keccak256=raw_hex(registry["runtimeKeccak"], 32),
        deploy_tx_hash=raw_hex(registry["deployTransaction"], 32),
        deploy_block_number=receipt.blockNumber, deploy_block_hash=block_hash,
        governance_address=raw_hex(identities["governanceAddress"], 20), status="ACTIVE")
    db = SessionLocal()
    try:
        existing_network = db.get(ChainNetwork, args.network_id)
        existing_deployment = db.get(ChainContractDeployment, args.deployment_id)
        if existing_network or existing_deployment:
            if not existing_network or not existing_deployment:
                raise RuntimeError("partial trusted-target bootstrap exists")
            if (bytes(existing_network.genesis_hash) != genesis_hash or
                    bytes(existing_deployment.contract_address) != deployment.contract_address or
                    bytes(existing_deployment.runtime_bytecode_keccak256) != deployment.runtime_bytecode_keccak256):
                raise RuntimeError("existing trusted target differs from deployment")
        else:
            db.add(network)
            db.flush()
            db.add(deployment)
            db.commit()
        print(json.dumps({"status": "ok", "networkId": args.network_id,
                          "deploymentId": args.deployment_id,
                          "chainId": identities["chainId"],
                          "registry": registry["address"]}))
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


if __name__ == "__main__":
    if not os.getenv("CARBONCHAIN_DATABASE_URL"):
        raise SystemExit("CARBONCHAIN_DATABASE_URL is required")
    main()
