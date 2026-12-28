"""Deploy the final V4 registry and frozen ZK verifier from release artifacts."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from eth_account import Account
from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from backend.keccak_identity import canonical_keccak  # noqa: E402
from v4_artifacts import validate_v4_artifacts  # noqa: E402

CHAIN_ID = 20261012
SETUP_MANIFEST = Path("zk/artifacts/CarbonChainZKProductSetupV2.json")
EXPECTED_SETUP_ID = "cc-zk-carbon-intensity-lte-v1-groth16-setup-v2"


def connect(url: str) -> Web3:
    web3 = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 10}))
    web3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
    if not web3.is_connected() or web3.eth.chain_id != CHAIN_ID:
        raise RuntimeError(f"RPC is unavailable or has the wrong chain id: {url}")
    return web3


def transact(web3: Web3, account, function):
    transaction = function.build_transaction({
        "from": account.address,
        "nonce": web3.eth.get_transaction_count(account.address, "pending"),
        "chainId": CHAIN_ID,
        "gasPrice": 0,
    })
    transaction.pop("type", None)
    transaction["gas"] = max(web3.eth.estimate_gas(transaction) * 12 // 10, 150_000)
    signed = account.sign_transaction(transaction)
    tx_hash = web3.eth.send_raw_transaction(signed.raw_transaction)
    receipt = web3.eth.wait_for_transaction_receipt(tx_hash, timeout=120, poll_latency=0.5)
    if receipt.status != 1:
        raise RuntimeError(f"transaction reverted: {tx_hash.hex()}")
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rpc", action="append", required=True, help="trusted RPC; repeat for quorum")
    parser.add_argument("--governance-key-file", type=Path, required=True)
    parser.add_argument("--relayer-address", required=True)
    parser.add_argument("--v4-build", type=Path, default=Path("contracts/build/v4"))
    parser.add_argument("--zk-artifact", type=Path,
                        default=Path("zk/artifacts/product-setup-v2/verifier-deploy.json"))
    parser.add_argument("--output", type=Path,
                        default=Path(".runtime/deployment-identities.json"))
    parser.add_argument("--env-output", type=Path,
                        default=Path(".runtime/deployment-public.env"))
    args = parser.parse_args()

    validate_v4_artifacts(args.v4_build)
    abi_path = args.v4_build / "CarbonPassportRegistryV4.abi.json"
    creation_path = args.v4_build / "CarbonPassportRegistryV4.creation.bin"

    key_text = args.governance_key_file.read_text(encoding="ascii").strip()
    account = Account.from_key(key_text)
    del key_text
    relayer = Web3.to_checksum_address(args.relayer_address)
    primary = connect(args.rpc[0])

    v4_abi = json.loads(abi_path.read_text(encoding="utf-8"))
    v4_creation = creation_path.read_text(encoding="ascii").strip()
    if not SETUP_MANIFEST.is_file():
        raise RuntimeError(f"missing current product setup manifest: {SETUP_MANIFEST}")
    setup_manifest = json.loads(SETUP_MANIFEST.read_text(encoding="utf-8"))
    if setup_manifest.get("setupId") != EXPECTED_SETUP_ID:
        raise RuntimeError("current product setup identity mismatch")
    try:
        expected_verifier_runtime = canonical_keccak(setup_manifest.get("verifierRuntimeKeccak", ""))
    except (TypeError, ValueError) as exc:
        raise RuntimeError("setup manifest has no valid verifier runtime identity") from exc
    zk_artifact = json.loads(args.zk_artifact.read_text(encoding="utf-8"))
    artifact_runtime = canonical_keccak(Web3.keccak(hexstr=zk_artifact["runtimeBytecode"]))
    declared_runtime = canonical_keccak(zk_artifact.get("runtimeKeccak", ""))
    if artifact_runtime != expected_verifier_runtime or declared_runtime != expected_verifier_runtime:
        raise RuntimeError("setup-v2 verifier artifact identity mismatch")
    if not zk_artifact.get("creationBytecode") or not zk_artifact.get("abi"):
        raise RuntimeError("incomplete setup-v2 verifier deployment artifact")
    v4_factory = primary.eth.contract(abi=v4_abi, bytecode=v4_creation)
    v4_receipt = transact(primary, account, v4_factory.constructor(account.address))
    v4 = primary.eth.contract(address=v4_receipt.contractAddress, abi=v4_abi)
    writer_role = v4.functions.ANCHOR_WRITER_ROLE().call()
    grant_receipt = transact(primary, account, v4.functions.grantRole(writer_role, relayer))
    if not v4.functions.hasRole(writer_role, relayer).call():
        raise RuntimeError("relayer writer role was not granted")

    zk_factory = primary.eth.contract(abi=zk_artifact["abi"], bytecode=zk_artifact["creationBytecode"])
    zk_receipt = transact(primary, account, zk_factory.constructor())

    addresses = {
        "registry": Web3.to_checksum_address(v4_receipt.contractAddress),
        "verifier": Web3.to_checksum_address(zk_receipt.contractAddress),
    }
    expected = {
        name: canonical_keccak(Web3.keccak(primary.eth.get_code(address)))
        for name, address in addresses.items()
    }
    if expected["verifier"] != expected_verifier_runtime:
        raise RuntimeError("deployed setup-v2 verifier runtime identity mismatch")
    observations = []
    for url in args.rpc:
        web3 = connect(url)
        row = {"rpc": url, "chainId": web3.eth.chain_id, "blockNumber": web3.eth.block_number}
        for name, address in addresses.items():
            code = bytes(web3.eth.get_code(address))
            if not code or canonical_keccak(Web3.keccak(code)) != expected[name]:
                raise RuntimeError(f"{name} runtime mismatch at {url}")
            row[f"{name}RuntimeKeccak"] = expected[name]
        observations.append(row)

    result = {
        "chainId": CHAIN_ID,
        "governanceAddress": account.address,
        "relayerAddress": relayer,
        "registry": {
            "address": addresses["registry"], "deployTransaction": v4_receipt.transactionHash.hex(),
            "deployBlock": v4_receipt.blockNumber, "receiptStatus": v4_receipt.status,
            "runtimeKeccak": expected["registry"], "grantWriterTransaction": grant_receipt.transactionHash.hex(),
        },
        "zkVerifier": {
            "address": addresses["verifier"], "deployTransaction": zk_receipt.transactionHash.hex(),
            "deployBlock": zk_receipt.blockNumber, "receiptStatus": zk_receipt.status,
            "runtimeKeccak": expected["verifier"],
            "setupId": setup_manifest["setupId"],
        },
        "rpcObservations": observations,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    args.env_output.write_text(
        f"CARBONCHAIN_CHAIN_V4_TARGET_CONTRACT_ADDRESS={addresses['registry']}\n"
        f"CARBONCHAIN_EVIDENCE_SIGNING_VERIFYING_CONTRACT={addresses['registry']}\n"
        f"CARBONCHAIN_ZK_BINDING_VERIFIER={addresses['verifier']}\n"
        f"CARBONCHAIN_ZK_RUNTIME_KECCAK={expected['verifier']}\n"
        f"CARBONCHAIN_CHAIN_V4_RUNTIME_KECCAK={expected['registry']}\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(args.output, 0o600)
        os.chmod(args.env_output, 0o600)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
