"""Deterministic competition dataset and signed certificate seeding."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import uuid

from auth import hash_password
from carbon_calculator import calculator
from certificate import generate_certificate
from identifiers import (create_battery_passport_number, create_factory_number,
                         create_production_batch_number, create_production_line_number)
from config import CERTIFICATE_DIR, PUBLIC_BASE_URL
from conformity import (METHODOLOGY_BASIS, METHODOLOGY_BOUNDARY,
                        METHODOLOGY_VERSION, rejection_comment, rule_conformity,
                        stage_rule_conformity)
from database import Base, SessionLocal, engine
from public_factor_catalog import ensure_public_factor_catalog
from models import (
    AuditLog, Battery, CarbonBlock, CertificateRequest, CertificateVersion,
    ConsortiumNode, ConsortiumOrganization, EmissionFactor, Enterprise,
    Factory, MethodologyVersion, ProductionBatch, ProductionLine,
    Supplier, SupplyChainRecord, User,
)

logger = logging.getLogger("carbonchain")

BATTERY_COUNT = 842
# Retained for compatibility with historical reset command arguments. Public
# passport identifiers are now random and do not use a release namespace.
DEMO_NAMESPACE = "".join(
    char for char in os.getenv("CARBONCHAIN_DEMO_NAMESPACE", "") if char.isalnum()
)[:16]
BATTERY_TYPES = ("LFP", "NCM523", "NCM622", "NCM811")
ROLE_ACCOUNTS = {
    "battery_manufacturer": [
        ("mfg01", "demo123456", "MFG_001", "东岳动力电池有限公司"),
        ("mfg02", "demo123456", "MFG_002", "海川新能源电池有限公司"),
        ("mfg03", "demo123456", "MFG_003", "中源智能电池有限公司"),
    ],
    "material_supplier": [
        ("material01", "demo123456", "MAT_001", "华源正极材料有限公司"),
        ("material02", "demo123456", "MAT_002", "新岭锂资源有限公司"),
        ("material03", "demo123456", "MAT_003", "辰光电池材料有限公司"),
    ],
    "logistics_provider": [
        ("logistics01", "demo123456", "LOG_001", "迅达绿色物流有限公司"),
        ("logistics02", "demo123456", "LOG_002", "安驰新能源物流有限公司"),
        ("logistics03", "demo123456", "LOG_003", "联程低碳运输有限公司"),
    ],
    "operating_enterprise": [
        ("operator01", "demo123456", "OPS_001", "城际新能源运营有限公司"),
        ("operator02", "demo123456", "OPS_002", "远航电池运营有限公司"),
        ("operator03", "demo123456", "OPS_003", "智行能源服务有限公司"),
    ],
    "second_life_enterprise": [
        ("secondlife01", "demo123456", "SEC_001", "启新梯次利用有限公司"),
        ("secondlife02", "demo123456", "SEC_002", "储能再生科技有限公司"),
        ("secondlife03", "demo123456", "SEC_003", "绿阶能源有限公司"),
    ],
    "recycler": [
        ("recycler01", "demo123456", "REC_001", "循环再生科技有限公司"),
        ("recycler02", "demo123456", "REC_002", "金源电池回收有限公司"),
        ("recycler03", "demo123456", "REC_003", "蓝环资源科技有限公司"),
    ],
}

# Demo-only regional ownership metadata. These locations represent plausible
# industrial clusters for the sample organizations and are not production claims.
ROLE_REGIONS = {
    "battery_manufacturer": ["江苏常州", "安徽合肥", "四川宜宾"],
    "material_supplier": ["江西赣州", "湖南长沙", "广东惠州"],
    "logistics_provider": ["上海", "浙江宁波", "广东广州"],
    "operating_enterprise": ["北京", "湖北武汉", "重庆"],
    "second_life_enterprise": ["江苏南京", "山东青岛", "福建厦门"],
    "recycler": ["浙江衢州", "河南洛阳", "广东韶关"],
}
ROLE_LOCATIONS = {
    "battery_manufacturer": [("江苏省", "常州市", "新北区", "龙城大道示范产业园"), ("安徽省", "合肥市", "包河区", "创新大道示范产业园"), ("四川省", "宜宾市", "翠屏区", "临港经济技术开发区")],
    "material_supplier": [("江西省", "赣州市", "章贡区", "稀金大道材料园"), ("湖南省", "长沙市", "岳麓区", "麓谷产业园"), ("广东省", "惠州市", "惠城区", "仲恺高新区")],
    "logistics_provider": [("上海市", "上海市", "浦东新区", "外高桥保税物流园"), ("浙江省", "宁波市", "北仑区", "梅山港区物流园"), ("广东省", "广州市", "南沙区", "南沙港综合物流园")],
    "operating_enterprise": [("北京市", "北京市", "朝阳区", "望京能源服务园"), ("湖北省", "武汉市", "江汉区", "中央商务区"), ("重庆市", "重庆市", "渝北区", "两江新区能源园")],
    "second_life_enterprise": [("江苏省", "南京市", "江宁区", "麒麟科创园"), ("山东省", "青岛市", "黄岛区", "西海岸储能产业园"), ("福建省", "厦门市", "同安区", "同安工业集中区")],
    "recycler": [("浙江省", "衢州市", "衢江区", "高新产业园区"), ("河南省", "洛阳市", "孟津区", "先进制造业开发区"), ("广东省", "韶关市", "曲江区", "循环经济产业园")],
}
REGULATOR_ACCOUNTS = [
    ("admin", "123456", "平台超级管理员", "super_admin", "碳链平台监管中心", "超级监管操作员"),
    ("admin1", "123456", "企业与证书审核员", "certificate_auditor", "碳链平台监管中心", "证书审核操作员"),
    ("admin2", "123456", "生命周期审核员", "lifecycle_auditor", "碳链平台监管中心", "生命周期审核操作员"),
]
ROLE_STAGE = {
    "material_supplier": ("MATERIAL_SUPPLY", 10, "材料供应"),
    "battery_manufacturer": ("MANUFACTURING", 20, "电池制造"),
    "logistics_provider": ("LOGISTICS", 30, "物流运输"),
    "operating_enterprise": ("OPERATION", 40, "运营维护"),
    "second_life_enterprise": ("SECOND_LIFE", 50, "梯次利用"),
    "recycler": ("RECYCLING", 60, "回收再生"),
}


def _grade(intensity: float) -> tuple[str, str]:
    if intensity <= 55:
        return "A+", "深绿标杆"
    if intensity <= 70:
        return "A", "绿色领先"
    if intensity <= 85:
        return "B", "低碳表现"
    if intensity <= 110:
        return "C", "需改进"
    return "D", "高碳排放"


def _digest(payload: dict) -> str:
    serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode()).hexdigest()


def _clear_certificate_files(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    resolved = directory.resolve()
    if resolved == resolved.anchor or len(resolved.parts) < 3:
        raise RuntimeError(f"unsafe certificate directory: {resolved}")
    for path in resolved.glob("cert_*.pdf"):
        path.unlink()


def _add_stage(
    db, *, battery_id: str, role: str, account: tuple[str, str, str, str],
    declared: float, status: str, index: int,
) -> SupplyChainRecord:
    _username, _password, enterprise_id, name = account
    stage, order, _label = ROLE_STAGE[role]
    private = {
        "declared_carbon_kg": round(declared, 2),
        "normalized_intensity": round(declared / (50 + index % 51), 4),
        "activity_data": {
            "source": "MES/ERP/TMS lifecycle integration",
            "batch_sequence": index + 1,
            "role": role,
        },
        "evidence_reference": f"EVD-{stage}-{index + 1:04d}",
    }
    data_hash = _digest({
        "battery_id": battery_id, "enterprise_id": enterprise_id,
        "stage": stage, "private_data": private,
    })
    record = SupplyChainRecord(
        id=str(uuid.uuid4()), battery_id=battery_id, stage=stage,
        stage_order=order, enterprise_id=enterprise_id,
        organization_name=name, grade=_grade(private["normalized_intensity"])[0],
        compliant=stage_rule_conformity(private),
        data_hash=data_hash, private_data=private, status=status,
        reviewed_at=datetime.now(timezone.utc) if status == "approved" else None,
    )
    db.add(record)
    return record


def seed_all(
    force: bool = False,
    *,
    battery_count: int = BATTERY_COUNT,
    certificate_dir: str | Path | None = None,
    public_base_url: str | None = None,
) -> dict:
    """Create a fresh demo dataset; certificates remain prepared until V3 batch signing."""
    if battery_count < 3:
        raise ValueError("battery_count must be at least three")
    cert_dir = Path(certificate_dir or CERTIFICATE_DIR)
    base_url = (public_base_url or PUBLIC_BASE_URL).rstrip("/")
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        if db.query(Battery).count() and not force:
            return get_stats(db)
        if force:
            for table in reversed(Base.metadata.sorted_tables):
                db.execute(table.delete())
            _clear_certificate_files(cert_dir)

        regulators = []
        for username, password, display_name, regulator_scope, institution, operator_name in REGULATOR_ACCOUNTS:
            user = User(
                username=username, password_hash=hash_password(password), role="regulator",
                regulator_scope=regulator_scope, enterprise_name=display_name,
                operator_id=username, operator_name=operator_name, regulator_institution=institution,
                is_demo_account=True, approved=True, active=True,
            )
            db.add(user)
            regulators.append(user)

        accounts_by_role = {}
        for role, accounts in ROLE_ACCOUNTS.items():
            accounts_by_role[role] = accounts
            for account_index, (username, password, enterprise_id, name) in enumerate(accounts):
                region = ROLE_REGIONS[role][account_index % len(ROLE_REGIONS[role])]
                province, city, district, street = ROLE_LOCATIONS[role][account_index % len(ROLE_LOCATIONS[role])]
                user = User(
                    username=username, password_hash=hash_password(password), role="enterprise",
                    enterprise_id=enterprise_id, enterprise_name=name,
                    contact_email=f"{username}@carbonchain.demo", supply_chain_role=role,
                    region=district,
                    province=province, city=city, district=district, street=street,
                    is_demo_account=True, approved=True,
                )
                stage = ROLE_STAGE[role][0]
                db.add_all([user, Enterprise(
                    enterprise_id=enterprise_id, name=name, region=district,
                    province=province, city=city, district=district, street=street, stage=stage,
                    supply_chain_role=role, verified=True,
                )])
        db.flush()
        reviewer = regulators[0]

        for material, values in calculator.FACTORS.items():
            category = "material"
            if "grid" in material or "electricity" in material:
                category = "energy"
            elif "transport" in material or "road" in material or "sea" in material:
                category = "transport"
            db.add(EmissionFactor(
                material=material, factor=values[0], unit=values[1],
                source=values[2] if len(values) > 2 else "行业估算",
                category=category, version="EF-CN-2026.1",
            ))
        db.flush()
        ensure_public_factor_catalog(db)
        db.add(MethodologyVersion(
            version=METHODOLOGY_VERSION, name="动力电池产品碳足迹核算方法",
            standard=f"{METHODOLOGY_BASIS} / ISO 14067:2018",
            boundary="cradle-to-gate", factor_version="EF-CN-2026.1",
            effective_from=datetime(2026, 1, 1), status="active",
            rules={"allocation": "mass-and-energy", "gwp": "IPCC AR6 GWP100"},
        ))
        for node_no, (organization_id, name, kind) in enumerate([
            ("ORG-REGULATOR", "监管机构", "regulator"),
            ("ORG-MANUFACTURER", "电池制造组织", "manufacturer"),
            ("ORG-SUPPLIER", "材料供应组织", "supplier"),
            ("ORG-RECYCLER", "回收利用组织", "recycler"),
        ], 1):
            db.add(ConsortiumOrganization(
                organization_id=organization_id, name=name,
                organization_type=kind, status="logical-single-host",
            ))
            db.add(ConsortiumNode(
                node_id=f"NODE-{node_no}", organization_id=organization_id,
                role="validator", endpoint=f"node{node_no}.carbonchain.internal:3030{node_no + 2}",
                validator_address=f"runtime-validator-{node_no}", status="logical-single-host",
            ))

        manufacturer_context = {}
        for mfg_no, account in enumerate(accounts_by_role["battery_manufacturer"], 1):
            enterprise_id, name = account[2], account[3]
            factory_id = create_factory_number(enterprise_id)
            db.add(Factory(
                factory_id=factory_id, enterprise_id=enterprise_id,
                name=f"{name}智能制造基地", location=["江苏常州", "安徽合肥", "四川宜宾"][mfg_no - 1],
                grid_region=["华东电网", "华东电网", "西南电网"][mfg_no - 1],
                annual_capacity_mwh=18000 + mfg_no * 2000,
            ))
            line_ids = []
            for line_no, process, intensity in ((1, "电芯制造", 32.8), (2, "模组装配", 12.4)):
                line_id = create_production_line_number(enterprise_id, line_no)
                line_ids.append(line_id)
                db.add(ProductionLine(
                    line_id=line_id, factory_id=factory_id, enterprise_id=enterprise_id,
                    name=f"智能产线 {line_no}", process_type=process,
                    energy_intensity_kwh=intensity + mfg_no, status="active",
                ))
            manufacturer_context[enterprise_id] = (factory_id, line_ids)
        for account in accounts_by_role["material_supplier"]:
            db.add(Supplier(
                supplier_id=f"SUP-{account[2]}", enterprise_id=account[2], name=account[3],
                material_category="正极材料与锂盐", risk_level="low", verified=True,
            ))

        now = datetime.now(timezone.utc)
        for index in range(battery_count):
            manufacturer_no = index % len(accounts_by_role["battery_manufacturer"])
            sequence = index // len(accounts_by_role["battery_manufacturer"]) + 1
            mfg = accounts_by_role["battery_manufacturer"][manufacturer_no]
            partner_slot = index % 3
            assignments = {
                role: accounts_by_role[role][partner_slot][2]
                for role in ROLE_ACCOUNTS if role != "battery_manufacturer"
            }
            production_date = now - timedelta(days=1 + index % 120)
            battery_id = create_battery_passport_number(mfg[2], production_date)
            battery_type = BATTERY_TYPES[index % len(BATTERY_TYPES)]
            capacity = round((47.6, 54.3, 61.8, 68.5, 74.9, 82.7, 91.4)[index % 7] + ((index * 11) % 9) * 0.2, 1)
            carbon_per_kwh = round((46.8, 53.7, 61.9, 69.4, 78.6, 88.9, 103.2, 116.7)[index % 8] + ((index * 17) % 13) * 0.27, 2)
            total_carbon = round(capacity * carbon_per_kwh, 2)
            grade, label = _grade(carbon_per_kwh)
            activated = index < battery_count - max(3, battery_count // 12)
            battery = Battery(
                battery_id=battery_id, passport_owner_enterprise_id=mfg[2],
                battery_type=battery_type, capacity_kwh=capacity,
                weight_kg=round(capacity * 6.2, 1), total_carbon_kg=total_carbon,
                carbon_per_kwh=round(carbon_per_kwh, 2), zkp_verified=True,
                valid_years=6, production_date=production_date,
                methodology_version=METHODOLOGY_VERSION, stage_assignments=assignments,
            )
            factory_id, line_ids = manufacturer_context[mfg[2]]
            line_id = line_ids[index % 2]
            material = accounts_by_role["material_supplier"][partner_slot]
            batch_id = create_production_batch_number(mfg[2], production_date)
            battery.factory_id = factory_id
            battery.production_line_id = line_id
            battery.batch_id = batch_id
            db.add(battery)
            db.add(ProductionBatch(
                batch_id=batch_id, enterprise_id=mfg[2], factory_id=factory_id,
                line_id=line_id, supplier_id=f"SUP-{material[2]}", battery_id=battery_id,
                production_date=production_date, quantity=100 + index % 80,
                process_parameters={
                    "dry_room_dew_point_c": -42 + index % 3,
                    "yield_pct": round(96.2 + index % 8 * 0.3, 1),
                    "renewable_electricity_pct": 22 + index % 35,
                }, quality_score=round(88 + index % 11 * 0.8, 1),
            ))

            manufacturing_private = {
                "declared_carbon_kg": total_carbon,
                "normalized_intensity": round(carbon_per_kwh, 4),
                "activity_data": {"boundary": "cradle-to-gate", "batch_id": batch_id},
                "evidence_reference": f"MES-{battery_id}",
            }
            manufacturing_hash = _digest({
                "battery_id": battery_id, "enterprise_id": mfg[2],
                "stage": "MANUFACTURING", "private_data": manufacturing_private,
            })
            db.add(SupplyChainRecord(
                id=str(uuid.uuid4()), battery_id=battery_id, stage="MANUFACTURING",
                stage_order=20, enterprise_id=mfg[2], organization_name=mfg[3],
                grade=grade, compliant=stage_rule_conformity(manufacturing_private),
                data_hash=manufacturing_hash, private_data=manufacturing_private,
                status="approved", reviewed_at=now,
            ))
            block_hash = _digest({"battery_id": battery_id, "data_hash": manufacturing_hash})
            db.add(CarbonBlock(
                battery_id=battery_id, stage="GENESIS", stage_order=20,
                enterprise_id=mfg[2], data_hash=manufacturing_hash,
                prev_block_hash="0" * 64, block_hash=block_hash,
                carbon_data={"boundary": "cradle-to-gate", "summary_hash": manufacturing_hash},
                chain_valid=True, timestamp=int(production_date.timestamp()),
            ))

            material_record = _add_stage(
                db, battery_id=battery_id, role="material_supplier", account=material,
                declared=180 + index % 40 * 2.2, status="approved", index=index,
            )
            stage_version = 1

            certificate_data = {
                "C_cradle_to_gate": total_carbon,
                "carbon_per_kWh": round(carbon_per_kwh, 2),
                "green_grade": grade, "green_label": label,
                "capacity_kwh": capacity,
                "methodology_version": METHODOLOGY_VERSION,
                "methodology_basis": METHODOLOGY_BASIS,
                "methodology_boundary": METHODOLOGY_BOUNDARY,
                "factor_catalog_version": "EF-PUBLIC-2026.1",
                "factor_snapshot": [{"source": "seeded public factor catalog"}],
                "activity_data_complete": True,
                # A small audit sample intentionally lacks traceable evidence. It
                # remains visible to regulators as a rejected queue record, while
                # the normal factory-output dataset stays predominantly conforming.
                "evidence_reference": "" if index % 20 == 19 else f"MES-{battery_id}",
            }
            conformity = rule_conformity(certificate_data)
            certificate_data["rule_conformity"] = conformity
            common = {
                "user_id": db.query(User.id).filter_by(username=mfg[0]).scalar(),
                "enterprise_id": mfg[2], "battery_id": battery_id,
                "battery_type": battery_type, "battery_data": certificate_data,
            }
            if conformity["is_conforming"]:
                issue_date = now - timedelta(hours=index % 48)
                expiry_date = issue_date + timedelta(days=6 * 365)
                serial = battery_id
                certificate_path = generate_certificate(
                    battery_id=battery_id, battery_type=battery_type,
                    total_carbon=total_carbon, carbon_per_kwh=carbon_per_kwh,
                    green_grade=grade, green_label=label, capacity_kwh=capacity,
                    valid_years=6, issue_date=issue_date, expiry_date=expiry_date,
                    certificate_serial=serial,
                    verification_code=f"{base_url}/login.html#/verify/{serial}",
                    manufacturer_name=mfg[3],
                    output_dir=str(cert_dir),
                )
                certificate_hash = hashlib.sha256(Path(certificate_path).read_bytes()).hexdigest()
                db.add(CertificateRequest(
                    **common, status="prepared", reviewer_id=reviewer.id,
                    review_comment="规则符合性完成，等待组织非对称签名与链上确认",
                    certificate_path=certificate_path, certificate_hash=certificate_hash,
                    certificate_serial=serial, signature_version=None, issue_date=issue_date,
                    certificate_template_key="carbonchain-standard-cn",
                    certificate_template_version="CN-2026.1",
                    expiry_date=expiry_date, reviewed_at=issue_date,
                    label_activated_at=issue_date + timedelta(minutes=30) if activated else None,
                ))
            else:
                db.add(CertificateRequest(
                    **common, status="rejected", reviewer_id=reviewer.id,
                    review_comment=rejection_comment(conformity), reviewed_at=now,
                ))

            approved_roles = []
            if index < battery_count // 3:
                approved_roles = ["logistics_provider", "operating_enterprise", "second_life_enterprise", "recycler"]
            elif index < battery_count // 2:
                approved_roles = ["logistics_provider", "operating_enterprise", "second_life_enterprise"]
            elif index < battery_count * 2 // 3:
                approved_roles = ["logistics_provider", "operating_enterprise"]
            elif index < battery_count * 5 // 6:
                approved_roles = ["logistics_provider"]
            for role_offset, role in enumerate(approved_roles, 2):
                record = _add_stage(
                    db, battery_id=battery_id, role=role,
                    account=accounts_by_role[role][partner_slot],
                    declared=35 + ROLE_STAGE[role][1] * 0.8 + index % 17,
                    status="approved", index=index,
                )
                stage_version += 1
            if battery_count * 5 // 6 <= index < battery_count - max(3, battery_count // 12):
                _add_stage(
                    db, battery_id=battery_id, role="logistics_provider",
                    account=accounts_by_role["logistics_provider"][partner_slot],
                    declared=54 + index % 9, status="pending", index=index,
                )

        db.add(AuditLog(
            user_id=reviewer.id, action="demo_dataset_reset", target="competition_dataset",
            detail=(f"Generated {battery_count} battery passports with rule-conformity "
                    f"decisions and {sum(len(items) for items in ROLE_ACCOUNTS.values())} demo enterprises"),
        ))
        db.commit()
        stats = get_stats(db)
        logger.info("Competition demo dataset created: %s", stats)
        return stats
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def get_stats(db=None) -> dict:
    owns_session = db is None
    db = db or SessionLocal()
    try:
        return {
            "users": db.query(User).count(),
            "enterprises": db.query(Enterprise).count(),
            "batteries": db.query(Battery).count(),
            "blocks": db.query(CarbonBlock).count(),
            "certificates": db.query(CertificateRequest).count(),
            "prepared_certificates": db.query(CertificateRequest).filter_by(status="prepared").count(),
            "signed_certificates": db.query(CertificateVersion).count(),
            "stage_records": db.query(SupplyChainRecord).count(),
            "outbox_pending": 0,
            "emission_factors": db.query(EmissionFactor).count(),
        }
    finally:
        if owns_session:
            db.close()
