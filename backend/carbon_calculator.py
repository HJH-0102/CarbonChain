"""动力电池全生命周期碳核算引擎
GB/T / ISO 14067 / T/CAAMTB 207-2024 方法学
"""
from decimal import Decimal, ROUND_HALF_UP, getcontext
from typing import Dict, Any

getcontext().prec = 50
MILLIONTH = Decimal("0.000001")

def _d(value: Any, default: str = "0") -> Decimal:
    if value is None:
        return Decimal(default)
    if isinstance(value, float):
        raise TypeError("authoritative carbon inputs must be Decimal or decimal strings")
    return value if isinstance(value, Decimal) else Decimal(str(value))


def _q(value: Decimal) -> Decimal:
    return value.quantize(MILLIONTH, rounding=ROUND_HALF_UP)


def _validated_decimal(value: Any, field: str, *, minimum: Decimal = Decimal("0"),
                       maximum: Decimal | None = None, exclusive_minimum: bool = False,
                       max_decimal_places: int | None = 6) -> Decimal:
    result = _d(value)
    if not result.is_finite():
        raise ValueError(f"{field} must be finite")
    if max_decimal_places is not None and result.as_tuple().exponent < -max_decimal_places:
        raise ValueError(f"{field} supports at most {max_decimal_places} decimal places")
    if result < minimum or (exclusive_minimum and result == minimum):
        operator = ">" if exclusive_minimum else ">="
        raise ValueError(f"{field} must be {operator} {minimum}")
    if maximum is not None and result > maximum:
        raise ValueError(f"{field} must be <= {maximum}")
    return result


def _validate_activity_inputs(battery_spec: Dict[str, Any], factor_overrides: Dict[str, Any]) -> None:
    _validated_decimal(battery_spec.get("capacity_kwh", "50"), "capacity_kwh",
                       minimum=Decimal("0"), exclusive_minimum=True)
    groups = {
        "materials": None,
        "transport": {"raw_distance_km", "distance_km", "raw_weight_t", "weight_t",
                      "fin_distance_km", "fin_weight_t"},
        "manufacturing": {"material_prep_electricity_kwh", "material_prep_direct_kg",
                          "cell_electricity_kwh", "electricity_kwh", "cell_direct_kg", "direct_kg"},
        "pack": {"assembly_electricity_kwh", "aluminum_case", "bms_pcb", "cooling_system",
                 "packaging_wood", "packaging_plastic", "weld_points"},
        "usage": {"total_charge_kwh", "efficiency", "lifetime_cycles"},
        "recycling": {"energy_kwh", "recovery_rate"},
    }
    for group, allowed_fields in groups.items():
        values = battery_spec.get(group, {})
        if not isinstance(values, dict):
            raise TypeError(f"{group} must be an object")
        for name, value in values.items():
            if allowed_fields is not None and name not in allowed_fields:
                continue
            field = f"{group}.{name}"
            if group == "recycling" and name == "recovery_rate":
                _validated_decimal(value, field, maximum=Decimal("1"))
            elif group == "usage" and name == "efficiency":
                _validated_decimal(value, field, minimum=Decimal("0"), maximum=Decimal("1"),
                                   exclusive_minimum=True)
            else:
                _validated_decimal(value, field)
    for name, value in factor_overrides.items():
        _validated_decimal(value, f"factor_overrides.{name}", max_decimal_places=None)

# 碳排放因子数据库 — 主要取自Ecoinvent 3.8生命周期数据库
# 中国电网因子来自生态环境部2024年发布值(0.581 kgCO2eq/kWh)
# 部分材料因子参考行业文献取均值，标"行业估算"的保守取偏高值

class CarbonCalculator:
    """碳核算引擎"""

    FACTORS = {
        "lithium_carbonate":   (9.0,  "kgCO2eq/kg"),
        "cobalt_sulfate":      (8.5,  "kgCO2eq/kg"),
        "nickel_sulfate":      (11.0, "kgCO2eq/kg"),
        "manganese_sulfate":   (3.2,  "kgCO2eq/kg"),
        "iron_phosphate":      (3.0,  "kgCO2eq/kg"),
        "graphite_synthetic":  (6.0,  "kgCO2eq/kg"),
        "graphite_natural":    (2.0,  "kgCO2eq/kg"),
        "graphite_anode":      (5.2,  "kgCO2eq/kg"),
        "electrolyte":         (8.0,  "kgCO2eq/kg"),
        "electrolyte_lipf6":   (12.5, "kgCO2eq/kg"),
        "nmp_solvent":         (4.8,  "kgCO2eq/kg"),
        "separator_pp":        (3.8,  "kgCO2eq/kg"),
        "separator_pe":        (3.5,  "kgCO2eq/kg"),
        "binder_pvdf":         (9.2,  "kgCO2eq/kg"),
        "aluminum_case":       (8.6,  "kgCO2eq/kg"),
        "aluminum_foil":       (8.1,  "kgCO2eq/kg"),
        "copper_foil":         (5.5,  "kgCO2eq/kg"),
        "steel_canister":      (2.3,  "kgCO2eq/kg"),
        "bms_pcb":             (15.0, "kgCO2eq/kg"),
        "cooling_system":      (5.0,  "kgCO2eq/kg"),
        "welding_energy":      (0.05, "kgCO2eq/焊点"),
        "packaging_wood":      (0.47, "kgCO2eq/kg"),
        "packaging_plastic":   (2.5,  "kgCO2eq/kg"),
        "china_grid_2024":     (0.581, "kgCO2eq/kWh"),
        "china_grid_2022":     (0.570, "kgCO2eq/kWh"),
        "eu_grid":             (0.276, "kgCO2eq/kWh"),
        "us_grid":             (0.386, "kgCO2eq/kWh"),
        "natural_gas":         (2.19,  "kgCO2eq/m3"),
        "diesel":              (2.63,  "kgCO2eq/L"),
        "coal":                (2.42,  "kgCO2eq/kg"),
        "road_transport":      (0.162, "kgCO2eq/t·km"),
        "rail_transport":      (0.024, "kgCO2eq/t·km"),
        "sea_transport":       (0.008, "kgCO2eq/t·km"),
        "air_transport":       (0.895, "kgCO2eq/t·km"),
    }

    # 各阶段参考占比 — 行业均值，用于用户缺省参数时的粗略估算
    # 数据来源：T/CAAMTB 207-2024 附录中的NCM523典型值拆分
    STAGE_REFERENCE = {
        "C1_raw_material":    0.12,
        "C2_material_prep":   0.10,
        "C3_cell_mfg":        0.20,
        "C4_pack_assembly":   0.04,
        "C5_distribution":    0.02,
        "C6_use_phase":       0.52,
        "C7_EoL_recycling":   0.00,
    }

    def __init__(self):
        self.raw_factors = {
            "lithium_carbonate": 9.0, "cobalt_sulfate": 8.5,
            "nickel_sulfate": 11.0, "manganese_sulfate": 3.2,
            "iron_phosphate": 3.0, "graphite_synthetic": 6.0,
            "graphite_natural": 2.0, "graphite_anode": 5.2,
            "nmp_solvent": 4.8, "electrolyte": 8.0,
            "electrolyte_lipf6": 12.5, "aluminum_case": 8.6,
            "aluminum_foil": 8.1, "copper_foil": 5.5,
            "separator_pp": 3.8, "separator_pe": 3.5,
            "binder_pvdf": 9.2, "steel_canister": 2.3,
        }
        self.decimal_factors = {key: _d(str(value[0])) for key, value in self.FACTORS.items()}

    def calculate(self, battery_spec: Dict[str, Any], factor_overrides: Dict[str, Any] | None = None) -> Dict[str, Any]:
        factor_overrides = factor_overrides or {}
        _validate_activity_inputs(battery_spec, factor_overrides)
        results = {}
        capacity = _d(battery_spec.get("capacity_kwh", "50"))
        grid = _d(factor_overrides.get("china_grid_2024", self.decimal_factors["china_grid_2024"]))

        # C1: 原材料获取与加工
        c1_mat = Decimal("0")
        materials = battery_spec.get("materials", {})
        for mat, amount in materials.items():
            factor = _d(str(self.raw_factors.get(mat, 0)))
            c1_mat += _d(amount) * factor

        transport = battery_spec.get("transport", {})
        dist_raw = _d(transport.get("raw_distance_km", transport.get("distance_km", "500")))
        wt_raw = _d(transport.get("raw_weight_t", transport.get("weight_t", capacity * _d("0.007"))))
        c1_trans = dist_raw * wt_raw * _d(factor_overrides.get("road_transport", self.decimal_factors["road_transport"]))
        c1 = c1_mat + c1_trans
        results["C1_raw_material"] = _q(c1)
        results["C1_material_emission"] = _q(c1_mat)
        results["C1_transport_emission"] = _q(c1_trans)

        # C2: 电池材料生产
        mfg = battery_spec.get("manufacturing", {})
        c2_elec = _d(mfg.get("material_prep_electricity_kwh", 0)) * grid
        c2_direct = _d(mfg.get("material_prep_direct_kg", 0))
        c2 = c2_elec + c2_direct
        if c2 == 0:
            c2 = c1_mat * _d("0.50")
        results["C2_material_prep"] = _q(c2)

        # C3: 电芯制造
        c3_elec = _d(mfg.get("cell_electricity_kwh", mfg.get("electricity_kwh", 0))) * grid
        c3_direct = _d(mfg.get("cell_direct_kg", mfg.get("direct_kg", 0)))
        c3 = c3_elec + c3_direct
        if c3 == 0:
            c3 = c1_mat * _d("0.40")
        results["C3_cell_manufacturing"] = _q(c3)

        # C4: 电池系统生产
        pack = battery_spec.get("pack", {})
        c4_elec = _d(pack.get("assembly_electricity_kwh", 0)) * grid
        c4_mat = Decimal("0")
        for pk_mat in ["aluminum_case", "bms_pcb", "cooling_system",
                        "packaging_wood", "packaging_plastic"]:
            amount = _d(pack.get(pk_mat, 0))
            if amount > 0:
                c4_mat += amount * self.decimal_factors[pk_mat]
        welds = _d(pack.get("weld_points", 0))
        c4_weld = welds * self.decimal_factors["welding_energy"]
        c4 = c4_elec + c4_mat + c4_weld
        if c4 == 0:
            c4 = c3 * _d("0.20")
        results["C4_pack_assembly"] = _q(c4)

        # C5: 分销运输
        dist_fin = _d(transport.get("fin_distance_km", transport.get("distance_km", "1000")))
        wt_fin = _d(transport.get("fin_weight_t", transport.get("weight_t", capacity * _d("0.007"))))
        mode = transport.get("mode", "road")
        trans_factor = factor_overrides.get(
            f"{mode}_transport", self.decimal_factors.get(f"{mode}_transport", self.decimal_factors["road_transport"])
        )
        c5 = dist_fin * wt_fin * _d(trans_factor)
        results["C5_distribution"] = _q(c5)

        # C6: 使用阶段
        usage = battery_spec.get("usage", {})
        charge_kwh = _d(usage.get("total_charge_kwh", 0))
        efficiency = max(_d(usage.get("efficiency", "0.90")), _d("0.01"))
        lifetime_cycles = _d(usage.get("lifetime_cycles", 1000))
        if charge_kwh == 0 and capacity > 0:
            charge_kwh = capacity * (1 / efficiency) * lifetime_cycles
        c6 = charge_kwh * grid / efficiency
        results["C6_use_phase"] = _q(c6)
        results["use_phase_cycles"] = lifetime_cycles

        # C7: 报废回收
        recycle = battery_spec.get("recycling", {})
        c7_energy = _d(recycle.get("energy_kwh", 0)) * grid
        recovery_rate = _d(recycle.get("recovery_rate", 0))
        c7_avoided = recovery_rate * c1_mat * _d("0.7")
        c7 = c7_energy - c7_avoided
        results["C7_end_of_life"] = _q(c7)

        ctg = c1 + c2 + c3 + c4 + c5
        results["C_cradle_to_gate"] = _q(ctg)
        ctgr = ctg + c6 + c7
        results["C_cradle_to_grave"] = _q(ctgr)
        life_energy = capacity * lifetime_cycles
        results["carbon_per_kWh"] = _q(ctg / capacity) if capacity else Decimal("0")
        results["carbon_per_cycle_kg"] = _q(ctgr / lifetime_cycles) if lifetime_cycles else Decimal("0")
        results.update(self._grade(results["carbon_per_kWh"]))
        return results

    def calculate_ctg(self, battery_spec: Dict[str, Any]) -> Dict[str, Any]:
        return self.calculate(battery_spec)

    # 碳表现分档—基于摇篮到大门(C1-C5)碳强度的平台比较指标。
    # 不是国家法定等级，也不单独决定证书签发资格。
    @staticmethod
    def _grade(carbon_per_kwh: Decimal) -> dict:
        if carbon_per_kwh <= 0:
            return {"green_grade": "N/A", "green_label": "数据异常"}
        if carbon_per_kwh <= Decimal("55"):
            return {"green_grade": "A+", "green_label": "深绿标杆"}
        elif carbon_per_kwh <= Decimal("70"):
            return {"green_grade": "A", "green_label": "绿色领先"}
        elif carbon_per_kwh <= Decimal("85"):
            return {"green_grade": "B", "green_label": "低碳表现"}
        elif carbon_per_kwh <= Decimal("110"):
            return {"green_grade": "C", "green_label": "需改进"}
        else:
            return {"green_grade": "D", "green_label": "高碳排放"}

    def quick_estimate(self, battery_type: str, capacity_kwh: Any) -> Dict[str, Any]:
        baselines = {"NCM811": 55, "NCM622": 65, "NCM523": 75, "LFP": 50}
        base = baselines.get(battery_type, 70)
        capacity = _validated_decimal(capacity_kwh, "capacity_kwh", minimum=Decimal("0"),
                                      exclusive_minimum=True)
        total_kg = _d(base) * capacity
        result = {"estimated_total_kg": _q(total_kg),
                  "carbon_per_kWh": _d(base),
                  "method": "type_estimation",
                  "confidence": "medium"}
        result.update(self._grade(base))
        return result

    def compare_batteries(self, batteries: list) -> list:
        return [{
            "battery_id": b["id"],
            "total_kg": self.calculate(b).get("C_cradle_to_gate", 0),
            "per_kwh": self.calculate(b)["carbon_per_kWh"],
            "grade": self.calculate(b)["green_grade"]
        } for b in batteries]

    def get_all_factors(self) -> list:
        return [{"material": mat, "factor": vals[0], "unit": vals[1]}
                for mat, vals in self.FACTORS.items()]


calculator = CarbonCalculator()
