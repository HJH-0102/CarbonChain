"""Disposable local EVM acceptance gate for the current public verifier."""
import json
import shutil
import subprocess
from pathlib import Path

from web3 import Web3
from web3.providers.eth_tester import EthereumTesterProvider

ROOT = Path(__file__).resolve().parents[2]
ART = ROOT / "zk/artifacts/product-setup-v2"
ACCEPTANCE = ART / "acceptance"


def main():
    deployment = json.loads((ART / "verifier-deploy.json").read_text())
    if not (ACCEPTANCE / "positive-proof.json").exists():
        subprocess.run(["node", str(ROOT / "zk/scripts/accept_product_setup_v2.cjs")], cwd=ROOT, check=True, capture_output=True, text=True)
    proof = json.loads((ACCEPTANCE / "positive-proof.json").read_text())
    signals = json.loads((ACCEPTANCE / "positive-public.json").read_text())
    abi = deployment["abi"]
    w3 = Web3(EthereumTesterProvider())
    account = w3.eth.accounts[0]
    contract = w3.eth.contract(abi=abi, bytecode=deployment["creationBytecode"])
    tx_hash = contract.constructor().transact({"from": account})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    verifier = w3.eth.contract(address=receipt.contractAddress, abi=abi)
    a = [int(value) for value in proof["pi_a"][:2]]
    b = [[int(value) for value in reversed(row)] for row in proof["pi_b"][:2]]
    c = [int(value) for value in proof["pi_c"][:2]]
    public = [int(value) for value in signals]
    valid = bool(verifier.functions.verifyProof(a, b, c, public).call())
    tampered = public[:]
    tampered[0] += 1
    try:
        tamper_result = bool(verifier.functions.verifyProof(a, b, c, tampered).call())
    except Exception:
        tamper_result = False
    code = w3.eth.get_code(receipt.contractAddress)
    result = {
        "provider": "local EthereumTesterProvider",
        "verifierAddress": receipt.contractAddress,
        "runtimeBytecodeKeccak": Web3.keccak(code).hex(),
        "validProof": valid,
        "tamperedPublicSignal": tamper_result,
        "productionModified": False,
        "serverAccessed": False,
    }
    print(json.dumps(result, indent=2))
    if not valid or tamper_result:
        raise SystemExit(1)
    shutil.rmtree(ACCEPTANCE, ignore_errors=True)


if __name__ == "__main__":
    main()
