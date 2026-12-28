"""Provision isolated local test identities without disclosing secret values."""
from __future__ import annotations

import argparse
import json
import os
import secrets
from pathlib import Path

import rlp
from eth_account import Account

from besu_key_access import (DEFAULT_BESU_IMAGE, secure_besu_data_directory,
                             secure_besu_key_directory)

CHAIN_ID = 20261012
VALIDATORS = (
    ("validator-regulator", "172.31.0.11"),
    ("validator-manufacturer", "172.31.0.12"),
    ("validator-operator", "172.31.0.13"),
    ("validator-recycler", "172.31.0.14"),
)
ORGANIZATIONS = (
    "ORG-REGULATOR", "ORG-SUPPLIER", "ORG-MANUFACTURER", "ORG-LOGISTICS",
    "ORG-OPERATOR", "ORG-SECOND-LIFE", "ORG-RECYCLER",
)
BUSINESS_OPERATIONS = (
    "passport.create", "stage.manufacturing", "stage.material", "stage.logistics",
    "stage.operation", "stage.second_life", "stage.recycling",
    "responsibility.transfer", "certificate.revoke", "certificate.expire",
    "evidence.assert", "handover.offer", "handover.accept", "zk.compliance.bind",
)


def private_file(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding="ascii")
    if os.name != "nt":
        os.chmod(path, 0o600)


def make_account(path: Path):
    account = Account.create()
    private_file(path, account.key.hex().removeprefix("0x"))
    return account


def signer_key(directory: Path, organization: str, purpose: str, allowed: tuple[str, ...]):
    directory.mkdir(parents=True, exist_ok=True)
    account = Account.create()
    passphrase = secrets.token_hex(32)
    key_id = f"{organization.removeprefix('ORG-').lower()}-{purpose.replace('_', '-')}-local"
    keystore_name = f"{purpose}.keystore.json"
    passphrase_name = f"{purpose}.passphrase"
    (directory / keystore_name).write_text(
        json.dumps(Account.encrypt(account.key, passphrase), separators=(",", ":")), encoding="utf-8")
    private_file(directory / passphrase_name, passphrase)
    return account, {
        "organization_id": organization, "key_id": key_id, "purpose": purpose,
        "address": account.address, "keystore": keystore_name,
        "passphrase_file": passphrase_name, "allowed_operations": list(allowed),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(".runtime"))
    parser.add_argument("--public-dir", type=Path, default=Path(".runtime/besu-public"))
    parser.add_argument("--env-output", type=Path, default=Path(".env.cleanroom"))
    parser.add_argument("--project-name", default="carbonchain-cleanroom")
    parser.add_argument("--besu-image", default=os.environ.get("BESU_IMAGE", DEFAULT_BESU_IMAGE))
    args = parser.parse_args()
    root = args.root.resolve()
    root.mkdir(parents=True, exist_ok=True)

    postgres_password = secrets.token_hex(32)
    private_file(root / "secrets/postgres_password", postgres_password)
    private_file(root / "secrets/jwt-secret", secrets.token_hex(32))
    governance = make_account(root / "secrets/governance.key")
    relayer = make_account(root / "secrets/relayer.key")
    (root / "secrets/governance.address").write_text(governance.address + "\n", encoding="ascii")
    (root / "secrets/relayer.address").write_text(relayer.address + "\n", encoding="ascii")

    validators = []
    static_nodes = []
    validator_addresses = {}
    for name, ip in VALIDATORS:
        validator_directory = root / f"besu/{name}"
        account = make_account(validator_directory / "key")
        secure_besu_key_directory(validator_directory, args.besu_image)
        secure_besu_data_directory(root / f"besu/data/{name}", args.besu_image)
        public_key = account._key_obj.public_key.to_bytes().hex()
        validators.append(bytes.fromhex(account.address.removeprefix("0x")))
        validator_addresses[name] = account.address
        static_nodes.append(f"enode://{public_key}@{ip}:30303")

    genesis = {
        "config": {"chainId": CHAIN_ID, "berlinBlock": 0, "londonBlock": 0,
                   "zeroBaseFee": True, "qbft": {"blockperiodseconds": 2,
                   "emptyblockperiodseconds": 30, "requesttimeoutseconds": 4,
                   "epochlength": 30000, "blockreward": "0"}},
        "nonce": "0x0", "timestamp": "0x0", "gasLimit": "0x1fffffffffffff",
        "difficulty": "0x1",
        "mixHash": "0x63746963616c2d62797465732d666f722d716266742d636f6e73656e737573",
        "coinbase": "0x0000000000000000000000000000000000000000",
        "alloc": {governance.address.removeprefix("0x"): {"balance": "0x3635C9ADC5DEA00000"}},
        "extraData": "0x" + rlp.encode([b"\0" * 32, validators, [], b"", []]).hex(),
    }
    args.public_dir.mkdir(parents=True, exist_ok=True)
    (args.public_dir / "genesis.json").write_text(json.dumps(genesis, indent=2) + "\n", encoding="utf-8")
    (args.public_dir / "static-nodes.json").write_text(json.dumps(static_nodes, indent=2) + "\n", encoding="utf-8")
    (args.public_dir / "validators.json").write_text(json.dumps(validator_addresses, indent=2) + "\n", encoding="utf-8")

    registry = []
    for organization in ORGANIZATIONS:
        directory = root / "signer-secrets" / organization
        business, business_policy = signer_key(directory, organization, "business", BUSINESS_OPERATIONS)
        policies = [business_policy]
        registry.append({"organizationId": organization, "keyId": business_policy["key_id"],
                         "role": "business", "address": business.address,
                         "publicKey": "0x04" + business._key_obj.public_key.to_bytes().hex()})
        if organization == "ORG-REGULATOR":
            issuer, issuer_policy = signer_key(
                directory, organization, "certificate_issuer", ("certificate.issue", "certificate.status"))
            policies.append(issuer_policy)
            registry.append({"organizationId": organization, "keyId": issuer_policy["key_id"],
                             "role": "certificate_issuer", "address": issuer.address,
                             "publicKey": "0x04" + issuer._key_obj.public_key.to_bytes().hex()})
        (directory / "policy.json").write_text(
            json.dumps({"version": 1, "keys": policies}, indent=2) + "\n", encoding="utf-8")
        private_file(directory / "signing-service-token", secrets.token_hex(32))

    (args.public_dir / "organization-signing-registry.json").write_text(
        json.dumps({"chainId": CHAIN_ID, "keys": registry}, indent=2) + "\n", encoding="utf-8")

    template = Path(".env.example").read_text(encoding="utf-8")
    replacements = {
        "CARBONCHAIN_ENV_FILE=.env": f"CARBONCHAIN_ENV_FILE={args.env_output.name}",
        "COMPOSE_PROJECT_NAME=carbonchain": f"COMPOSE_PROJECT_NAME={args.project_name}",
        "CHANGE_ME": postgres_password,
        "BESU_PUBLIC_DIR=./.runtime/besu-public": f"BESU_PUBLIC_DIR={args.public_dir.as_posix()}",
    }
    for old, new in replacements.items():
        template = template.replace(old, new)
    args.env_output.write_text(template, encoding="utf-8")
    if os.name != "nt":
        os.chmod(args.env_output, 0o600)
    print(json.dumps({"status": "ok", "chainId": CHAIN_ID, "validators": len(validators),
                      "signerServices": len(ORGANIZATIONS), "publicRegistryKeys": len(registry),
                      "governanceAddress": governance.address, "relayerAddress": relayer.address}))


if __name__ == "__main__":
    main()
