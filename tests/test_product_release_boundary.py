from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_product_startup_has_no_demo_seed_dependency():
    source = (ROOT / "backend/main.py").read_text(encoding="utf-8")
    assert "from seed_data" not in source
    assert "seed_all(" not in source
    assert "DEMO_ENTERPRISE_PASSWORDS" not in source


def test_current_zk_setup_manifest_is_public_and_complete():
    import json

    manifest = json.loads((ROOT / "zk/artifacts/CarbonChainZKProductSetupV2.json").read_text())
    assert manifest["setupId"] == "cc-zk-carbon-intensity-lte-v1-groth16-setup-v2"
    assert manifest["predicateId"] == "CC-ZK-CARBON-INTENSITY-LTE-25-v1"
    assert manifest["constraintCount"] == 1356
    assert manifest["publicSignals"] == ["commitment", "manifestHi128", "manifestLo128", "thresholdScaled"]
    assert "entropy" not in json.dumps(manifest).lower()
