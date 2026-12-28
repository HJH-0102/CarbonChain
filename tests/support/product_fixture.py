"""Idempotent test-only business data for API contract tests."""
from datetime import datetime, timezone
import uuid

from auth import hash_password
from carbon_calculator import CarbonCalculator
from models import Battery, CarbonBlock, CertificateRequest, EmissionFactor, Enterprise, Organization, User
from public_factor_catalog import PUBLIC_FACTOR_METADATA


def ensure_product_fixture(db):
    org_specs = {
        "ORG-REGULATOR": ("Test regulator", "regulator"),
        "ORG-MANUFACTURER": ("Test manufacturer", "manufacturer"),
        "ORG-LOGISTICS": ("Test logistics", "logistics"),
        "ORG-OPERATOR": ("Test operator", "operator"),
        "ORG-SUPPLIER": ("Test supplier", "supplier"),
        "ORG-SECOND-LIFE": ("Test second life", "operator"),
        "ORG-RECYCLER": ("Test recycler", "operator"),
    }
    org_ids = {}
    for code, (name, kind) in org_specs.items():
        organization = db.query(Organization).filter_by(code=code).one_or_none()
        if organization is None:
            organization = Organization(id=str(uuid.uuid4()), code=code, name=name,
                                        organization_type=kind, status="ACTIVE")
            db.add(organization)
            db.flush()
        org_ids[code] = organization.id

    def ensure_enterprise(enterprise_id, name, stage, org_code, role):
        enterprise = db.query(Enterprise).filter_by(enterprise_id=enterprise_id).one_or_none()
        if enterprise is None:
            enterprise = Enterprise(enterprise_id=enterprise_id, name=name, stage=stage,
                                    organization_id=org_ids[org_code], supply_chain_role=role,
                                    verified=True, data_quality="test_fixture")
            db.add(enterprise)
            db.flush()
        return enterprise

    def ensure_user(username, password, role, org_code, enterprise_id=None,
                    enterprise_name=None, scope=None, supply_chain_role="battery_manufacturer"):
        user = db.query(User).filter_by(username=username).one_or_none()
        if user is None:
            user = User(username=username, password_hash=hash_password(password), role=role,
                        enterprise_id=enterprise_id, enterprise_name=enterprise_name,
                        organization_id=org_ids[org_code], regulator_scope=scope,
                        regulator_institution="Test regulator" if scope else None,
                        supply_chain_role=supply_chain_role, approved=True, active=True,
                        data_quality="test_fixture")
            db.add(user)
            db.flush()
        return user

    for index in range(1, 4):
        enterprise_id = f"MFG_{index:03d}"
        ensure_enterprise(enterprise_id, f"Test manufacturer {index}", "MANUFACTURING",
                          "ORG-MANUFACTURER", "battery_manufacturer")
        ensure_user(f"mfg{index:02d}", "test-enterprise-123456", "enterprise",
                    "ORG-MANUFACTURER", enterprise_id, f"Test manufacturer {index}")
    for username, scope in (("admin", "super_admin"), ("admin1", "certificate_auditor"),
                            ("admin2", "lifecycle_auditor")):
        ensure_user(username, "123456", "regulator", "ORG-REGULATOR", scope=scope)

    role_specs = (
        ("logistics_provider", "ORG-LOGISTICS", "logistics", "LOGISTICS"),
        ("operating_enterprise", "ORG-OPERATOR", "operator", "OPERATOR"),
        ("second_life_enterprise", "ORG-SECOND-LIFE", "secondlife", "SECOND"),
        ("recycler", "ORG-RECYCLER", "recycler", "RECYCLER"),
        ("material_supplier", "ORG-SUPPLIER", "material", "MAT"),
    )
    for role, org_code, prefix, enterprise_prefix in role_specs:
        for index in range(1, 4):
            enterprise_id = f"{enterprise_prefix}_{index:03d}"
            ensure_enterprise(enterprise_id, f"Test {role} {index}", role.upper(),
                              org_code, role)
            ensure_user(f"{prefix}{index:02d}", "test-enterprise-123456", "enterprise",
                        org_code, enterprise_id, f"Test {role} {index}",
                        supply_chain_role=role)

    db.flush()
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    for index in range(1, 4):
        battery_id = f"BATTERY{index:013d}"
        if db.query(Battery).filter_by(battery_id=battery_id).one_or_none() is None:
            db.add(Battery(battery_id=battery_id, passport_owner_enterprise_id=f"MFG_{index:03d}",
                           battery_type="LFP", capacity_kwh=60, total_carbon_kg=3600,
                           carbon_per_kwh=60, valid_years=6, production_date=now,
                           data_quality="test_fixture", source_type="test_fixture",
                           verification_level="offchain_reviewed"))
    db.flush()

    certificates = (
        ("mfg01", "MFG_001", f"BATTERY{1:013d}", "pending", "TEST-PENDING-001", True),
        ("mfg01", "MFG_001", f"BATTERY{1:013d}", "rejected", "TEST-REJECTED-001", False),
        ("mfg01", "MFG_001", f"BATTERY{1:013d}", "prepared", "TEST-PREPARED-001", True),
        ("mfg03", "MFG_003", f"BATTERY{3:013d}", "prepared", "TEST-PREPARED-003", True),
    )
    for username, enterprise_id, battery_id, status, serial, conforming in certificates:
        if db.query(CertificateRequest).filter_by(certificate_serial=serial).one_or_none() is None:
            user = db.query(User).filter_by(username=username).one()
            data = {"carbon_per_kWh": 60, "rule_conformity": {
                "is_conforming": conforming,
                "reasons": [] if conforming else ["evidence_reference_missing"]}}
            db.add(CertificateRequest(user_id=user.id, enterprise_id=enterprise_id,
                                      battery_id=battery_id, battery_type="LFP",
                                      battery_data=data, status=status,
                                      certificate_serial=serial, created_at=now))

    db.flush()
    for material, values in CarbonCalculator.FACTORS.items():
        if db.query(EmissionFactor).filter_by(material=material).one_or_none() is None:
            db.add(EmissionFactor(material=material, factor=values[0], unit=values[1],
                                  source="test-fixture", category="test",
                                  version="EF-PUBLIC-2026.1", is_public=True,
                                  **PUBLIC_FACTOR_METADATA.get(material, {})))
    if db.query(CarbonBlock).filter_by(block_hash="b" * 64).one_or_none() is None:
        db.add(CarbonBlock(battery_id=f"BATTERY{1:013d}", stage="MANUFACTURING",
                           stage_order=20, enterprise_id="MFG_001", data_hash="a" * 64,
                           prev_block_hash="0" * 64, block_hash="b" * 64,
                           carbon_data={"carbon_per_kWh": 60}, chain_valid=True,
                           timestamp=int(now.timestamp())))
    db.commit()
