"""Explainable competition-grade manufacturing simulation and carbon intelligence."""
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
import hashlib
import json
import statistics
import uuid

from models import (
    AIAnalysisRun, Battery, CertificateRequest, ConsortiumNode,
    ConsortiumOrganization, Factory, MethodologyVersion, ProductionBatch,
    ProductionLine, Supplier, User,
)

MODEL_VERSION = "CC-EXPLAIN-2026.1"


def _decimal(value, default="0") -> Decimal:
    return Decimal(str(default if value is None else value))


def _rounded_float(value, places=2) -> float:
    quantum = Decimal(1).scaleb(-places)
    return float(_decimal(value).quantize(quantum, rounding=ROUND_HALF_UP))


def ensure_simulated_context(db) -> None:
    if not db.get(MethodologyVersion, "CCF-2026.1"):
        db.add(MethodologyVersion(
            version="CCF-2026.1", name="动力电池产品碳足迹核算方法",
            standard="ISO 14067 / GHG Protocol Product Standard",
            boundary="cradle-to-gate", factor_version="EF-CN-2026.1",
            effective_from=datetime(2026, 1, 1),
            rules={"allocation": "mass-and-energy", "gwp": "IPCC AR6 GWP100"},
        ))
    organizations = [
        ("ORG-REGULATOR", "监管机构", "regulator"),
        ("ORG-MANUFACTURER", "电池制造组织", "manufacturer"),
        ("ORG-SUPPLIER", "材料供应组织", "supplier"),
        ("ORG-RECYCLER", "回收利用组织", "recycler"),
    ]
    for index, (organization_id, name, kind) in enumerate(organizations, 1):
        if not db.get(ConsortiumOrganization, organization_id):
            db.add(ConsortiumOrganization(
                organization_id=organization_id, name=name, organization_type=kind,
                status="logical-single-host",
            ))
        node_id = f"NODE-{index}"
        if not db.get(ConsortiumNode, node_id):
            db.add(ConsortiumNode(
                node_id=node_id, organization_id=organization_id, role="validator",
                endpoint=f"node{index}.carbonchain.internal:3030{index + 2}",
                validator_address=f"pending-runtime-discovery-{index}",
                status="logical-single-host",
            ))

    enterprises = db.query(User).filter(User.role == "enterprise", User.approved == True).all()
    for user in enterprises:
        enterprise_id = user.enterprise_id
        factory_id = f"FAC-{enterprise_id}"
        supplier_id = f"SUP-{enterprise_id}"
        if not db.get(Factory, factory_id):
            db.add(Factory(
                factory_id=factory_id, enterprise_id=enterprise_id,
                name=f"{user.enterprise_name or enterprise_id}智能制造基地",
                location="中国华东示范园区", grid_region="华东电网",
                annual_capacity_mwh=12000,
            ))
        if not db.get(Supplier, supplier_id):
            db.add(Supplier(
                supplier_id=supplier_id, enterprise_id=enterprise_id,
                name=f"{user.enterprise_name or enterprise_id}核心材料供应商",
                material_category="正极材料与锂盐", risk_level="medium",
            ))
        for line_no, process, intensity in ((1, "电芯制造", 34.5), (2, "模组装配", 12.8)):
            line_id = f"LINE-{enterprise_id}-{line_no}"
            if not db.get(ProductionLine, line_id):
                db.add(ProductionLine(
                    line_id=line_id, factory_id=factory_id, enterprise_id=enterprise_id,
                    name=f"智能产线 {line_no}", process_type=process,
                    energy_intensity_kwh=intensity,
                ))
        batteries = db.query(Battery).filter(Battery.passport_owner_enterprise_id == enterprise_id).all()
        for offset, battery in enumerate(batteries):
            if battery.batch_id:
                continue
            batch_id = f"BATCH-{battery.battery_id.removeprefix('BAT_')}"
            line_id = f"LINE-{enterprise_id}-{1 + offset % 2}"
            produced = battery.created_at or datetime.now(timezone.utc)
            battery.batch_id = batch_id
            battery.factory_id = factory_id
            battery.production_line_id = line_id
            battery.production_date = produced
            battery.methodology_version = "CCF-2026.1"
            db.add(ProductionBatch(
                batch_id=batch_id, enterprise_id=enterprise_id, factory_id=factory_id,
                line_id=line_id, supplier_id=supplier_id, battery_id=battery.battery_id,
                production_date=produced, quantity=120 + offset % 80,
                process_parameters={"dry_room_dew_point_c": -42, "yield_pct": 96.8,
                                    "renewable_electricity_pct": 24 + offset % 20},
                quality_score=_rounded_float(max(70, 100 - abs(float(_decimal(battery.carbon_per_kwh, 80)) - 70) / 2), 1),
            ))
    db.commit()


def manufacturing_context(db, enterprise_id: str) -> dict:
    factories = db.query(Factory).filter_by(enterprise_id=enterprise_id).all()
    lines = db.query(ProductionLine).filter_by(enterprise_id=enterprise_id).all()
    suppliers = db.query(Supplier).filter_by(enterprise_id=enterprise_id).all()
    batches = db.query(ProductionBatch).filter_by(enterprise_id=enterprise_id).all()
    return {
        "simulation": True,
        "factories": [{"factory_id": item.factory_id, "name": item.name, "location": item.location,
                       "grid_region": item.grid_region, "annual_capacity_mwh": item.annual_capacity_mwh}
                      for item in factories],
        "lines": [{"line_id": item.line_id, "factory_id": item.factory_id, "name": item.name,
                   "process_type": item.process_type, "energy_intensity_kwh": item.energy_intensity_kwh,
                   "status": item.status} for item in lines],
        "suppliers": [{"supplier_id": item.supplier_id, "name": item.name,
                       "material_category": item.material_category, "risk_level": item.risk_level,
                       "verified": item.verified} for item in suppliers],
        "batches": [{"batch_id": item.batch_id, "battery_id": item.battery_id,
                     "factory_id": item.factory_id, "line_id": item.line_id,
                     "production_date": item.production_date.isoformat(), "quantity": item.quantity,
                     "quality_score": item.quality_score} for item in batches],
    }


def analyze_battery(db, battery: Battery, enterprise_id: str) -> AIAnalysisRun:
    certificate = db.query(CertificateRequest).filter_by(battery_id=battery.battery_id).order_by(
        CertificateRequest.created_at.desc()
    ).first()
    activity = certificate.battery_data if certificate and certificate.battery_data else {}
    serialized = json.dumps(activity, ensure_ascii=False, sort_keys=True, default=str)
    input_hash = hashlib.sha256(serialized.encode()).hexdigest()
    peers = [value for (value,) in db.query(Battery.carbon_per_kwh).filter(
        Battery.battery_type == battery.battery_type, Battery.carbon_per_kwh > 0
    ).all()]
    peer_median = statistics.median([_decimal(value) for value in peers]) if peers else _decimal(battery.carbon_per_kwh)
    actual = _decimal(battery.carbon_per_kwh)
    predicted = _rounded_float(actual * Decimal("0.7") + peer_median * Decimal("0.3"))

    flags = []
    if actual <= 0:
        flags.append("碳强度缺失或为零")
    if actual > 130:
        flags.append("碳强度显著高于行业合理区间")
    if battery.capacity_kwh <= 0:
        flags.append("额定容量无效")
    required = {
        "总碳排放": ("C_cradle_to_gate", "C_total", "total_carbon_kg"),
        "单位碳强度": ("carbon_per_kWh", "carbon_per_kwh"),
        "绿色等级": ("green_grade",),
    }
    missing = [label for label, aliases in required.items() if not any(activity.get(field) not in (None, "") for field in aliases)]
    if missing:
        flags.append("核算结果缺少字段：" + "、".join(missing))
    completeness = max(0, 100 - len(missing) * 18 - len(flags) * 6)
    electricity_reduction = 6.8
    logistics_reduction = 2.0
    recycling_reduction = 2.5
    potential = round(min(18, electricity_reduction + logistics_reduction + recycling_reduction), 1)
    scenario = {
        "name": "低碳协同方案",
        "actions": [
            {"lever": "绿电替代", "change": "+15%", "estimated_reduction_pct": electricity_reduction},
            {"lever": "运输路径优化", "change": "-20%", "estimated_reduction_pct": logistics_reduction},
            {"lever": "材料回收率", "change": "+10%", "estimated_reduction_pct": recycling_reduction},
        ],
        "optimized_carbon_per_kwh": _rounded_float(actual * (Decimal("1") - _decimal(potential) / Decimal("100"))),
    }
    run = AIAnalysisRun(
        id=str(uuid.uuid4()), battery_id=battery.battery_id, enterprise_id=enterprise_id,
        model_version=MODEL_VERSION, input_hash=input_hash, quality_score=float(completeness),
        predicted_carbon_per_kwh=predicted, potential_reduction_pct=potential,
        anomaly_flags=flags, explanation={
            "method": "同型号稳健中位数基线 + 当前样本加权预测",
            "actual": _rounded_float(actual), "peer_median": _rounded_float(peer_median), "peer_count": len(peers),
            "prediction_weight": {"current_sample": 0.7, "peer_baseline": 0.3},
        }, recommended_scenario=scenario,
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def analysis_payload(run: AIAnalysisRun) -> dict:
    return {
        "id": run.id, "battery_id": run.battery_id, "model_version": run.model_version,
        "input_hash": run.input_hash, "quality_score": run.quality_score,
        "predicted_carbon_per_kwh": run.predicted_carbon_per_kwh,
        "potential_reduction_pct": run.potential_reduction_pct,
        "anomaly_flags": run.anomaly_flags, "explanation": run.explanation,
        "recommended_scenario": run.recommended_scenario,
        "created_at": run.created_at.isoformat() if run.created_at else None,
    }
