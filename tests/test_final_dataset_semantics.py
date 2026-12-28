import importlib.util
from pathlib import Path
import sys


_path = Path(__file__).parents[1] / "seed" / "final-demo" / "semantic_dataset.py"
_spec = importlib.util.spec_from_file_location("final_dataset_semantics", _path)
_module = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules[_spec.name] = _module
_spec.loader.exec_module(_module)

BUSINESS_SEED = _module.BUSINESS_SEED
DATASET_SPEC_VERSION = _module.DATASET_SPEC_VERSION
generate_semantic_batteries = _module.generate_semantic_batteries
semantic_manifest = _module.semantic_manifest


def test_final_semantic_generation_is_reproducible_and_scoped():
    first = [row.as_dict() for row in generate_semantic_batteries()]
    second = [row.as_dict() for row in generate_semantic_batteries()]
    assert first == second
    assert len(first) == 842
    assert len({row["battery_id"] for row in first}) == 842
    assert len({row["batch_no"] for row in first}) == 24
    assert all(row["source"]["generationRuleVersion"] == DATASET_SPEC_VERSION for row in first)
    assert BUSINESS_SEED


def test_final_semantic_generation_preserves_correlations_and_constraints():
    rows = generate_semantic_batteries()
    manifest = semantic_manifest(rows)
    assert sum(manifest["chemistryDistribution"].values()) == 842
    assert sum(manifest["formFactorDistribution"].values()) == 842
    assert sum(manifest["lifecycleStageDistribution"].values()) == 842
    assert {row.factory_id for row in rows} == {"CC-FACTORY-01", "CC-FACTORY-02", "CC-FACTORY-03"}
    assert all(row.rated_energy_kwh > 0 for row in rows)
    assert all(0 < row.soh_percent <= 100 for row in rows)
    assert all(row.cradle_to_gate_kgco2e > 0 for row in rows)
