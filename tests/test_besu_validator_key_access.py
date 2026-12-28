import os
import subprocess
import sys
from pathlib import Path

import pytest
from deployment.scripts import besu_key_access


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deployment/scripts/validate-besu-validator-keys.py"


def test_besu_preflight_uses_production_directory_mount():
    source = SCRIPT.read_text(encoding="utf-8")
    assert 'f"{directory.resolve()}:/node:ro"' in source
    assert ":/node/key:ro" not in source
    assert "--node-private-key-file=/node/key" in source
    assert '"--entrypoint", "/opt/besu/bin/besu"' not in source


@pytest.mark.skipif(os.name == "nt", reason="POSIX ownership semantics required")
def test_root_owned_private_directory_is_rejected_for_non_root_besu(tmp_path):
    uid, gid = besu_key_access.besu_application_identity()
    if uid == 0:
        pytest.skip("pinned image application identity is root")
    directory = tmp_path / "validator"
    directory.mkdir()
    directory.chmod(0o700)
    os.chown(directory, 0, 0)
    with pytest.raises(ValueError, match="ownership mismatch"):
        besu_key_access.assert_private_directory(directory, uid, gid, "validator secret directory")


def test_provisioned_besu_keys_are_private(tmp_path):
    runtime = tmp_path / ".runtime"
    public_dir = runtime / "besu-public"
    env_file = tmp_path / ".env.cleanroom"
    result = subprocess.run(
        [sys.executable, str(ROOT / "deployment/scripts/provision-cleanroom.py"),
         "--root", str(runtime), "--public-dir", str(public_dir),
         "--env-output", str(env_file)],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    for name in ("validator-regulator", "validator-manufacturer",
                 "validator-operator", "validator-recycler"):
        key = runtime / "besu" / name / "key"
        data = runtime / "besu" / "data" / name
        assert len(key.read_text(encoding="ascii").strip()) == 64
        assert data.is_dir()
        if os.name != "nt":
            assert key.stat().st_mode & 0o077 == 0
            assert data.stat().st_mode & 0o777 == 0o700
    assert "password" not in result.stdout.lower()


@pytest.mark.skipif(os.environ.get("CARBONCHAIN_RUN_DOCKER_TESTS") != "1",
                    reason="requires the pinned Besu Docker image")
def test_besu_container_reads_all_provisioned_keys(tmp_path):
    runtime = tmp_path / ".runtime"
    public_dir = runtime / "besu-public"
    env_file = tmp_path / ".env.cleanroom"
    subprocess.run(
        [sys.executable, str(ROOT / "deployment/scripts/provision-cleanroom.py"),
         "--root", str(runtime), "--public-dir", str(public_dir),
         "--env-output", str(env_file)], cwd=ROOT, check=True,
    )
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(runtime),
         "--public-dir", str(public_dir)], cwd=ROOT,
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert '"status": "PASS"' in result.stdout
