from pathlib import Path


def test_zk_runtime_root_matches_source_and_flattened_image_layout():
    source_root = Path(__file__).resolve().parents[1]
    module_path = source_root / "backend" / "zk_carbon_service.py"
    source_expression = module_path.read_text(encoding="utf-8")

    assert "_SOURCE_ROOT = Path(__file__).resolve().parents[1]" in source_expression
    assert "_SOURCE_ROOT if (_SOURCE_ROOT / \"zk\").is_dir()" in source_expression
    assert (source_root / "zk" / "artifacts" / "product-setup-v2").is_dir()
