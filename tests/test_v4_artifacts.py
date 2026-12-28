import importlib.util
import json
import shutil
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]


def _load():
    path = ROOT / "deployment/scripts/v4_artifacts.py"
    spec = importlib.util.spec_from_file_location("v4_artifacts_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fixture(tmp_path):
    module = _load()
    artifacts = tmp_path / "v4"
    shutil.copytree(ROOT / "contracts/build/v4", artifacts)
    source = tmp_path / "CarbonPassportRegistryV4.sol"
    shutil.copy(ROOT / "contracts/CarbonPassportRegistryV4.sol", source)
    return module, artifacts, source


def test_packaged_v4_artifacts_validate(tmp_path):
    module, artifacts, source = _fixture(tmp_path)
    result = module.validate_v4_artifacts(artifacts, source)
    assert result["status"] == "PASS"
    assert result["runtimeBytecodeKeccak256"].startswith("0x")
    assert len(result["runtimeBytecodeKeccak256"]) == 66


@pytest.mark.parametrize("tamper", ["CarbonPassportRegistryV4.runtime.bin", "artifact-manifest.json"])
def test_v4_tamper_fails_closed(tmp_path, tamper):
    module, artifacts, source = _fixture(tmp_path)
    target = artifacts / tamper
    if target.suffix == ".json":
        data = json.loads(target.read_text())
        data["runtime_bytecode_sha256"] = "0" * 64
        target.write_text(json.dumps(data))
    else:
        target.write_text(target.read_text()[:-2] + "00")
    with pytest.raises(module.V4ArtifactError):
        module.validate_v4_artifacts(artifacts, source)


def test_v4_missing_artifact_fails_closed(tmp_path):
    module, artifacts, source = _fixture(tmp_path)
    (artifacts / "CarbonPassportRegistryV4.creation.bin").unlink()
    with pytest.raises(module.V4ArtifactError):
        module.validate_v4_artifacts(artifacts, source)


def test_v4_source_binding_fails_closed(tmp_path):
    module, artifacts, source = _fixture(tmp_path)
    source.write_text(source.read_text() + "\n")
    with pytest.raises(module.V4ArtifactError):
        module.validate_v4_artifacts(artifacts, source)
