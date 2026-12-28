"""Deterministic business-semantic generator for the final dataset.

This module deliberately stops before database writes, signing, and chain
submission.  It is the reproducible input layer used by the reviewed rebuild
executor; cryptographic values must remain runtime-generated.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import date, timedelta
import hashlib
import json
import random
from typing import Any


DATASET_SPEC_VERSION = "CarbonChain-Final-Dataset-v1"
BUSINESS_SEED = "carbonchain-final-v1-business-20261014"
GENERATED_COUNT = 842

CHEMISTRIES = ("LFP", "NMC622", "NMC811")
FORM_FACTORS = ("prismatic", "pouch", "cylindrical")
LIFECYCLE_STAGES = (
    "manufactured",
    "logistics",
    "in_operation",
    "second_life",
    "recycling",
)


@dataclass(frozen=True)
class SemanticBattery:
    battery_id: str
    trace_code: str
    factory_id: str
    production_line_id: str
    batch_no: str
    production_date: str
    chemistry: str
    form_factor: str
    lifecycle_stage: str
    nominal_voltage_v: float
    nominal_capacity_ah: float
    rated_energy_kwh: float
    mass_kg: float
    carbon_intensity_kgco2e_per_kwh: float
    cradle_to_gate_kgco2e: float
    age_days: int
    cycle_count: int
    soh_percent: float
    source: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _rng() -> random.Random:
    seed = int.from_bytes(hashlib.sha256(BUSINESS_SEED.encode()).digest(), "big")
    return random.Random(seed)


def _weighted_choice(rng: random.Random, values: tuple[str, ...], weights: tuple[int, ...]) -> str:
    return rng.choices(values, weights=weights, k=1)[0]


def _round(value: float, digits: int = 3) -> float:
    return round(value, digits)


def generate_semantic_batteries(count: int = GENERATED_COUNT) -> list[SemanticBattery]:
    if count != GENERATED_COUNT:
        raise ValueError("the final rebuild requires exactly 842 generated records")

    rng = _rng()
    batches = []
    for batch_index in range(24):
        size = 36 if batch_index < 2 else 35
        batches.append((batch_index, size))

    # Batch targets create correlated cells while the seeded jitter gives each
    # record a distinct but physically plausible semantic projection.
    batch_targets = {
        index: {
            "capacity": rng.uniform(48.0, 92.0),
            "carbon": rng.uniform(18.0, 105.0),
            "yield": rng.uniform(96.0, 99.2),
        }
        for index, _ in batches
    }
    start = date(2024, 1, 2)
    rows: list[SemanticBattery] = []
    sequence = 0
    for batch_index, batch_size in batches:
        factory_index = batch_index % 3 + 1
        line_index = batch_index % 3 + 1
        target = batch_targets[batch_index]
        batch_date = start + timedelta(days=batch_index * 11)
        batch_no = f"CC-F{factory_index:02d}-B{batch_index + 1:03d}"
        for cell_index in range(batch_size):
            sequence += 1
            chemistry = _weighted_choice(rng, CHEMISTRIES, (48, 32, 20))
            form_factor = _weighted_choice(rng, FORM_FACTORS, (68, 22, 10))
            stage = _weighted_choice(rng, LIFECYCLE_STAGES, (14, 8, 46, 14, 18))
            capacity_ah = max(40.0, target["capacity"] + rng.gauss(0, 1.7))
            voltage = {"LFP": 3.2, "NMC622": 3.65, "NMC811": 3.7}[chemistry]
            energy = capacity_ah * voltage / 1000
            carbon = max(12.0, target["carbon"] + rng.gauss(0, 2.4))
            mass = energy * {"prismatic": 6.0, "pouch": 5.5, "cylindrical": 6.4}[form_factor]
            age_days = {"manufactured": 14, "logistics": 75, "in_operation": 480,
                        "second_life": 920, "recycling": 1460}[stage] + rng.randrange(0, 45)
            cycles = {"manufactured": 8, "logistics": 30, "in_operation": 620,
                      "second_life": 1080, "recycling": 1450}[stage] + rng.randrange(0, 80)
            fade = min(0.34, cycles * 0.00011 + age_days * 0.000015)
            soh = _round(max(0.0, min(100.0, (1 - fade) * 100 + rng.gauss(0, 0.35))), 2)
            production_date = batch_date + timedelta(days=cell_index % 3)
            battery_id = f"CC-FINAL-{sequence:04d}"
            rows.append(SemanticBattery(
                battery_id=battery_id,
                trace_code=f"CC-TR-{production_date:%Y%m%d}-{sequence:04d}",
                factory_id=f"CC-FACTORY-{factory_index:02d}",
                production_line_id=f"CC-F{factory_index:02d}-LINE-{line_index:02d}",
                batch_no=batch_no,
                production_date=production_date.isoformat(),
                chemistry=chemistry,
                form_factor=form_factor,
                lifecycle_stage=stage,
                nominal_voltage_v=voltage,
                nominal_capacity_ah=_round(capacity_ah, 2),
                rated_energy_kwh=_round(energy, 3),
                mass_kg=_round(mass, 2),
                carbon_intensity_kgco2e_per_kwh=_round(carbon, 3),
                cradle_to_gate_kgco2e=_round(energy * carbon, 3),
                age_days=age_days,
                cycle_count=cycles,
                soh_percent=soh,
                source={
                    "chemistry": {"classification": "PUBLIC_RANGE", "sourceFamily": "BatPaC"},
                    "manufacturing": {"classification": "MODEL_DERIVED", "sourceFamily": "KIproBatt/CAMP"},
                    "carbon": {"classification": "SYNTHETIC_CORRELATED", "sourceFamily": "GREET/LCA"},
                    "aging": {"classification": "MODEL_DERIVED", "sourceFamily": "CALCE/NASA"},
                    "generationRuleVersion": DATASET_SPEC_VERSION,
                },
            ))
    assert len(rows) == count
    return rows


def semantic_manifest(rows: list[SemanticBattery]) -> dict[str, Any]:
    def counts(field: str) -> dict[str, int]:
        result: dict[str, int] = {}
        for row in rows:
            key = getattr(row, field)
            result[key] = result.get(key, 0) + 1
        return dict(sorted(result.items()))

    return {
        "datasetSpecVersion": DATASET_SPEC_VERSION,
        "businessSeed": BUSINESS_SEED,
        "generatedBatteryCount": len(rows),
        "batchCount": len({row.batch_no for row in rows}),
        "chemistryDistribution": counts("chemistry"),
        "formFactorDistribution": counts("form_factor"),
        "lifecycleStageDistribution": counts("lifecycle_stage"),
        "sourceFamilies": ["KIproBatt", "coating/calendering", "Argonne CAMP", "BatPaC", "GREET/LCA", "CALCE/NASA"],
    }


if __name__ == "__main__":
    rows = generate_semantic_batteries()
    print(json.dumps(semantic_manifest(rows), ensure_ascii=False, indent=2))
