from pathlib import Path

import yaml


def test_relayer_mounts_production_jwt_secret_read_only():
    compose = yaml.safe_load(Path("compose.yaml").read_text(encoding="utf-8"))
    volumes = compose["services"]["relayer"]["volumes"]

    assert any("/run/secrets/jwt-secret:ro" in volume for volume in volumes)


def test_api_does_not_mount_signer_secret_root_or_private_key_tree():
    compose = yaml.safe_load(Path("compose.yaml").read_text(encoding="utf-8"))
    volumes = compose["services"]["api"]["volumes"]
    assert not any("/run/final-secrets" in volume for volume in volumes)
    assert not any("signer-secrets}:/" in volume for volume in volumes)
    assert len([volume for volume in volumes if "/run/signer-tokens/" in volume]) == 7
    assert not any("signer-secrets" in volume for volume in compose["services"]["relayer"]["volumes"])
    environment = compose["services"]["api"]["environment"]
    assert all(value.startswith("/run/signer-tokens/") for key, value in environment.items()
               if key.startswith("CARBONCHAIN_SIGNER_TOKEN_"))


def test_migration_is_pre_runtime_and_has_no_runtime_mounts_or_api_port():
    compose = yaml.safe_load(Path("compose.yaml").read_text(encoding="utf-8"))
    migration = compose["services"]["migration"]

    assert migration["command"] == ["alembic", "upgrade", "head"]
    assert migration["networks"] == ["application"]
    assert "ports" not in migration
    assert "volumes" not in migration
    assert migration["restart"] == "no"

    serialized = str(migration).lower()
    for forbidden in (
        "carbonchainzkproductpolic",
        "/run/secrets",
        "signer-secrets",
        "keystore",
        "jwt",
        "relayer.key",
        "governance.key",
    ):
        assert forbidden not in serialized


def test_migration_does_not_use_api_runtime_service():
    compose = yaml.safe_load(Path("compose.yaml").read_text(encoding="utf-8"))
    migration = compose["services"]["migration"]
    api = compose["services"]["api"]

    assert migration["command"] != api["command"]
    assert "ports" in api
    assert "ports" not in migration


def test_each_signer_mounts_only_its_own_secret_directory_and_shared_public_policy():
    compose = yaml.safe_load(Path("compose.yaml").read_text(encoding="utf-8"))
    for service, config in compose["services"].items():
        if not service.startswith("signer-"):
            continue
        organization = "ORG-" + service.removeprefix("signer-").upper()
        secret_mounts = [volume for volume in config["volumes"] if ":/run/secrets:ro" in volume]
        policy_mounts = [volume for volume in config["volumes"] if isinstance(volume, dict) and volume.get("target") == "/runtime/zk/CarbonChainZKProductPolicyV2.json"]
        assert config["environment"]["CARBONCHAIN_SIGNING_POLICY"] == "/run/secrets/policy.json"
        assert len(secret_mounts) == 1
        assert len(policy_mounts) == 1
        assert policy_mounts[0]["type"] == "bind"
        assert policy_mounts[0]["read_only"] is True
        assert policy_mounts[0]["bind"]["create_host_path"] is False
        assert organization in secret_mounts[0]
        assert "/runtime/zk/CarbonChainZKProductPolicyV2.json" not in config["environment"]["CARBONCHAIN_SIGNING_POLICY"]
