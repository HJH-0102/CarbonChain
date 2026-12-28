from decimal import Decimal

import pytest

from backend.carbon_calculator import CarbonCalculator, _q
from main import BatteryUploadRequest


@pytest.fixture
def calculator():
    return CarbonCalculator()


@pytest.fixture
def valid_spec():
    return {
        "capacity_kwh": "50.000000",
        "materials": {"lithium_carbonate": "1.000000"},
        "transport": {"raw_distance_km": "10", "raw_weight_t": "0.1",
                      "fin_distance_km": "20", "fin_weight_t": "0.1"},
        "manufacturing": {"material_prep_electricity_kwh": "0",
                          "cell_electricity_kwh": "0"},
        "pack": {"assembly_electricity_kwh": "0"},
        "usage": {"total_charge_kwh": "0", "efficiency": "0.9", "lifetime_cycles": "1000"},
        "recycling": {"energy_kwh": "0", "recovery_rate": "0"},
    }


def test_decimal_calculation_repeatability_rounding_and_aggregates(calculator, valid_spec):
    first = calculator.calculate(valid_spec)
    assert first == calculator.calculate(valid_spec)
    assert _q(Decimal("0.0000005")) == Decimal("0.000001")
    assert first["C_cradle_to_gate"] == sum(
        first[key] for key in ("C1_raw_material", "C2_material_prep", "C3_cell_manufacturing",
                               "C4_pack_assembly", "C5_distribution")
    )
    assert first["C_cradle_to_grave"] == sum(
        first[key] for key in ("C_cradle_to_gate", "C6_use_phase", "C7_end_of_life")
    )
    assert first["carbon_per_kWh"] == (first["C_cradle_to_gate"] / Decimal("50")).quantize(
        Decimal("0.000001")
    )
    assert all(isinstance(first[key], Decimal) for key in (
        "C1_raw_material", "C2_material_prep", "C3_cell_manufacturing",
        "C4_pack_assembly", "C5_distribution", "C6_use_phase",
        "C7_end_of_life", "C_cradle_to_gate", "C_cradle_to_grave",
        "carbon_per_kWh",
    ))


def test_half_up_rounding_both_sides_of_half_microgram():
    assert _q(Decimal("0.0000004")) == Decimal("0.000000")
    assert _q(Decimal("0.0000005")) == Decimal("0.000001")
    assert _q(Decimal("0.0000015")) == Decimal("0.000002")


def test_zero_transport_is_accepted_and_has_zero_transport_result(calculator, valid_spec):
    spec = {**valid_spec, "transport": {
        "raw_distance_km": "0", "raw_weight_t": "0",
        "fin_distance_km": "0", "fin_weight_t": "0",
    }}
    result = calculator.calculate(spec)
    assert result["C1_transport_emission"] == Decimal("0.000000")
    assert result["C5_distribution"] == Decimal("0.000000")


def test_nonnegative_inputs_allow_zero_and_minimum_positive_capacity(calculator, valid_spec):
    zero = {**valid_spec, "capacity_kwh": "0.01", "materials": {"lithium_carbonate": "0"},
            "transport": {"raw_distance_km": "0", "raw_weight_t": "0",
                          "fin_distance_km": "0", "fin_weight_t": "0"}}
    assert calculator.calculate(zero)["C1_raw_material"] == Decimal("0.000000")


@pytest.mark.parametrize("group,field", [
    ("materials", "lithium_carbonate"),
    ("transport", "raw_distance_km"),
    ("transport", "fin_weight_t"),
    ("manufacturing", "cell_electricity_kwh"),
    ("manufacturing", "cell_direct_kg"),
    ("pack", "assembly_electricity_kwh"),
    ("recycling", "energy_kwh"),
])
def test_negative_physical_activity_is_rejected(calculator, valid_spec, group, field):
    spec = {**valid_spec, group: {**valid_spec[group], field: "-0.000001"}}
    with pytest.raises(ValueError):
        calculator.calculate(spec)


@pytest.mark.parametrize("value", ["0", "-1"])
def test_capacity_must_be_strictly_positive(calculator, valid_spec, value):
    with pytest.raises(ValueError):
        calculator.calculate({**valid_spec, "capacity_kwh": value})


def test_capacity_minimum_positive_value_is_accepted(calculator, valid_spec):
    assert calculator.calculate({**valid_spec, "capacity_kwh": "0.000001"})["carbon_per_kWh"] >= 0


def test_quick_estimate_rejects_invalid_capacity(calculator):
    with pytest.raises(ValueError):
        calculator.quick_estimate("LFP", "-1")
    with pytest.raises(ValueError, match="at most 6 decimal places"):
        calculator.quick_estimate("LFP", "10.0000001")


@pytest.mark.parametrize("payload", [
    {"capacity_kwh": "0"},
    {"materials": {"lithium_carbonate": "-0.1"}},
    {"manufacturing": {"cell_electricity_kwh": "-0.1"}},
    {"transport": {"raw_distance_km": "-0.1"}},
    {"recycling": {"recovery_rate": "1.01"}},
    {"recycling": {"energy_kwh": "0.0000001"}},
])
def test_upload_schema_rejects_invalid_carbon_inputs(payload):
    with pytest.raises(ValueError):
        BatteryUploadRequest.model_validate(payload)


def test_upload_schema_accepts_six_decimal_activity_value():
    request = BatteryUploadRequest.model_validate({
        "materials": {"lithium_carbonate": "1.123456"},
    })
    assert request.materials["lithium_carbonate"] == "1.123456"


@pytest.mark.parametrize("group,field", [
    ("materials", "lithium_carbonate"), ("transport", "raw_distance_km"),
    ("manufacturing", "cell_direct_kg"), ("pack", "weld_points"),
    ("usage", "total_charge_kwh"), ("recycling", "energy_kwh"),
])
def test_seven_decimal_places_are_rejected_without_rounding(calculator, valid_spec, group, field):
    spec = {**valid_spec, group: {**valid_spec[group], field: "1.0000001"}}
    with pytest.raises(ValueError, match="at most 6 decimal places"):
        calculator.calculate(spec)


@pytest.mark.parametrize("rate", ["0", "1"])
def test_recycling_rate_inclusive_bounds(calculator, valid_spec, rate):
    spec = {**valid_spec, "recycling": {**valid_spec["recycling"], "recovery_rate": rate}}
    calculator.calculate(spec)


@pytest.mark.parametrize("rate", ["-0.000001", "1.000001"])
def test_recycling_rate_out_of_range_is_rejected(calculator, valid_spec, rate):
    spec = {**valid_spec, "recycling": {**valid_spec["recycling"], "recovery_rate": rate}}
    with pytest.raises(ValueError):
        calculator.calculate(spec)


@pytest.mark.parametrize("efficiency", ["0", "1.000001", "-0.1"])
def test_efficiency_must_be_in_open_closed_unit_interval(calculator, valid_spec, efficiency):
    spec = {**valid_spec, "usage": {**valid_spec["usage"], "efficiency": efficiency}}
    with pytest.raises(ValueError):
        calculator.calculate(spec)


@pytest.mark.parametrize("efficiency", ["0.000001", "1"])
def test_efficiency_valid_bounds(calculator, valid_spec, efficiency):
    spec = {**valid_spec, "usage": {**valid_spec["usage"], "efficiency": efficiency}}
    calculator.calculate(spec)


def test_stage_fallbacks_are_retained_and_factor_inputs_are_validated(calculator, valid_spec):
    result = calculator.calculate(valid_spec)
    assert result["C2_material_prep"] == Decimal("4.500000")
    assert result["C3_cell_manufacturing"] == Decimal("3.600000")
    assert result["C4_pack_assembly"] == Decimal("0.720000")
    precise_factor = calculator.calculate(valid_spec, {"china_grid_2024": "0.58123456789"})
    assert precise_factor["C3_cell_manufacturing"] == Decimal("3.600000")
    with pytest.raises(ValueError):
        calculator.calculate(valid_spec, {"china_grid_2024": "-0.1"})


def test_nonfinite_and_float_authoritative_values_fail_closed(calculator, valid_spec):
    with pytest.raises(ValueError, match="finite"):
        calculator.calculate({**valid_spec, "materials": {"lithium_carbonate": "NaN"}})
    with pytest.raises(TypeError, match="Decimal or decimal strings"):
        calculator.calculate({**valid_spec, "materials": {"lithium_carbonate": 1.0}})
