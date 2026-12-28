"""Regression coverage for the pre-runtime migration boundary."""
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
POLICY_TARGET = "/runtime/zk/CarbonChainZKProductPolicyV2.json"


def _compose():
    return yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))


def test_migration_can_run_before_policy_finalization():
    services = _compose()["services"]
    migration = services["migration"]

    assert migration["command"] == ["alembic", "upgrade", "head"]
    assert migration["depends_on"]["postgres"]["condition"] == "service_healthy"
    assert migration["networks"] == ["application"]
    assert migration["environment"] == {"CARBONCHAIN_ENV": "migration"}
    assert "volumes" not in migration
    assert "ports" not in migration
    assert POLICY_TARGET not in repr(migration)


def test_runtime_services_remain_fail_closed_until_policy_exists():
    services = _compose()["services"]
    for name in (
        "api",
        "signer-regulator",
        "signer-supplier",
        "signer-manufacturer",
        "signer-logistics",
        "signer-operator",
        "signer-second-life",
        "signer-recycler",
    ):
        mount = next(
            volume for volume in services[name]["volumes"]
            if isinstance(volume, dict) and volume.get("target") == POLICY_TARGET
        )
        assert mount["type"] == "bind"
        assert mount["read_only"] is True
        assert mount["bind"]["create_host_path"] is False


def test_canonical_migration_script_targets_dedicated_service():
    script = (ROOT / "deployment/scripts/migrate.sh").read_text(encoding="utf-8")
    assert "docker compose run --rm migration" in script
    assert "docker compose run --rm api" not in script


def test_deployment_guide_does_not_route_pre_policy_migration_through_api():
    guide = (ROOT / "docs/deployment.md").read_text(encoding="utf-8")
    assert "run --rm migration" in guide
    assert "run --rm api alembic" not in guide
