"""Deterministic, public-range activity profiles for the 842 demo batteries.

The profiles are inputs to the existing CarbonCalculator.  They deliberately
do not contain a target carbon intensity or a precomputed grade.  Values are
model-derived within public industry ranges and are labelled for evidence
provenance by the caller.
"""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP
import hashlib
import random


PROFILE_VERSION = "PUBLIC-INDUSTRY-RANGE-2026.1"
PROFILE_SEED = "carbonchain-public-battery-activity-v1"

CHEMISTRY_MATERIALS = {
    "LFP": {
        "iron_phosphate": Decimal("45.0"),
        "lithium_carbonate": Decimal("8.0"),
        "graphite_natural": Decimal("8.0"),
        "electrolyte": Decimal("5.0"),
        "separator_pp": Decimal("1.5"),
        "binder_pvdf": Decimal("0.5"),
    },
    "NCM523": {
        "nickel_sulfate": Decimal("23.0"),
        "cobalt_sulfate": Decimal("11.0"),
        "manganese_sulfate": Decimal("11.0"),
        "lithium_carbonate": Decimal("7.2"),
        "graphite_synthetic": Decimal("8.0"),
        "electrolyte": Decimal("5.0"),
        "separator_pp": Decimal("1.5"),
        "binder_pvdf": Decimal("0.5"),
    },
    "NCM622": {
        "nickel_sulfate": Decimal("28.0"),
        "cobalt_sulfate": Decimal("9.0"),
        "manganese_sulfate": Decimal("9.0"),
        "lithium_carbonate": Decimal("7.2"),
        "graphite_synthetic": Decimal("8.0"),
        "electrolyte": Decimal("5.0"),
        "separator_pp": Decimal("1.5"),
        "binder_pvdf": Decimal("0.5"),
    },
    "NCM811": {
        "nickel_sulfate": Decimal("38.0"),
        "cobalt_sulfate": Decimal("4.5"),
        "manganese_sulfate": Decimal("4.5"),
        "lithium_carbonate": Decimal("7.2"),
        "graphite_synthetic": Decimal("8.0"),
        "electrolyte": Decimal("5.0"),
        "separator_pp": Decimal("1.5"),
        "binder_pvdf": Decimal("0.5"),
    },
}


def _decimal(value: Decimal) -> str:
    return format(value.quantize(Decimal("0.001"), rounding=ROUND_HALF_UP), "f")


def _rng(index: int) -> random.Random:
    seed = hashlib.sha256(f"{PROFILE_SEED}:{index}".encode("ascii")).digest()
    return random.Random(int.from_bytes(seed, "big"))


def _chemistry(index: int) -> str:
    bucket = index % 100
    if bucket < 40:
        return "LFP"
    if bucket < 70:
        return "NCM523"
    if bucket < 90:
        return "NCM622"
    return "NCM811"


def build_activity_profile(index: int) -> dict:
    """Return one authoritative upload payload using decimal strings only."""
    if not 0 <= index < 842:
        raise ValueError("index must be in [0, 841]")
    rng = _rng(index)
    chemistry = _chemistry(index)
    capacity = Decimal(str(round(rng.uniform(48.0, 92.0), 1)))
    scale = capacity / Decimal("50")
    materials = {
        key: _decimal(value * scale)
        for key, value in CHEMISTRY_MATERIALS[chemistry].items()
    }

    # These are public-range manufacturing electricity bands for efficient,
    # conventional, and older/high-loss cell lines.  The band is an activity
    # input; the calculator determines the resulting carbon grade.
    band = index % 11
    if band in (0, 1):
        electricity_per_kwh = Decimal(str(round(rng.uniform(18.0, 38.0), 2)))
    elif band in (2, 3, 4, 5, 6):
        electricity_per_kwh = Decimal(str(round(rng.uniform(40.0, 82.0), 2)))
    elif band in (7, 8, 9):
        electricity_per_kwh = Decimal(str(round(rng.uniform(84.0, 142.0), 2)))
    else:
        electricity_per_kwh = Decimal(str(round(rng.uniform(145.0, 185.0), 2)))
    manufacturing_total = capacity * electricity_per_kwh

    raw_weight = capacity * Decimal(str(round(rng.uniform(0.0060, 0.0080), 4)))
    raw_distance = Decimal(str(rng.randrange(350, 1801, 50)))
    return {
        "battery_type": chemistry,
        "capacity_kwh": _decimal(capacity),
        "materials": materials,
        "manufacturing": {
            "electricity_kwh": _decimal(manufacturing_total),
            "material_prep_electricity_kwh": _decimal(manufacturing_total * Decimal("0.35")),
            "cell_electricity_kwh": _decimal(manufacturing_total * Decimal("0.65")),
        },
        "transport": {
            "raw_distance_km": _decimal(raw_distance),
            "raw_weight_t": _decimal(raw_weight),
        },
        "evidence_reference": f"PUBLIC-RANGE-{PROFILE_VERSION}-{index + 1:04d}",
        "activity_provenance": {
            "profile_version": PROFILE_VERSION,
            "chemistry_source": "public battery chemistry ranges; BatPaC/GREET family",
            "manufacturing_source": "public cell-line energy ranges; Argonne CAMP/KIproBatt family",
            "transport_source": "public road freight activity range; GLEC/DEFRA factor family",
            "classification": "MODEL_DERIVED_FROM_PUBLIC_RANGES",
        },
    }
