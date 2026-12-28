from pathlib import Path
import sys

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))

import main  # noqa: E402
from auth import create_token, hash_password  # noqa: E402
from database import get_db  # noqa: E402
from models import (Base, Battery, CertificateRequest, CertificateVersion,
                    Organization, OrganizationSigningKey, SignedBusinessOperation,
                    SupplyChainRecord, User)  # noqa: E402
from business_signing import prepare_operation  # noqa: E402
from signing_helpers import patch_signing_service, register_signing_keys  # noqa: E402
from evidence.adapters import CarbonEvidenceBuilder  # noqa: E402
from evidence.orchestration import attest_package  # noqa: E402
from signing_protocol import certificate_typed_data, sign_typed_data  # noqa: E402
import certificate_signing  # noqa: E402


def login(client, username, password):
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200 and response.json()["success"]


def csrf(client):
    return {"X-CSRF-Token": client.cookies.get("carbonchain_csrf")}


def assume_user(client, Session, username):
    with Session() as db:
        user = db.query(User).filter_by(username=username).one()
        token = create_token(user.id, user.role, user.enterprise_id, user.auth_version)
    client.cookies.set("carbonchain_session", token)
    client.cookies.set("carbonchain_csrf", "v30-test-csrf")


def sensitive_paths(value, path="root"):
    forbidden = {
        "carbon_per_kwh", "total_carbon_kg", "carbon_per_kWh", "C_cradle_to_gate",
        "private_data", "carbon_data", "declared_carbon_kg", "normalized_intensity",
    }
    found = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key in forbidden:
                found.append(f"{path}.{key}")
            found.extend(sensitive_paths(item, f"{path}.{key}"))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(sensitive_paths(item, f"{path}[{index}]"))
    return found


def test_v30_manufacturer_gate_visibility_and_downstream_state_machine(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'v30.db'}", connect_args={"check_same_thread": False}
    )
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(engine)
    battery_id = "BAT_ENT_MFG_001"
    with Session() as db:
        db.add_all([
                Organization(id="ORG-MANUFACTURER", code="ORG-MANUFACTURER", name="制造组织", organization_type="manufacturer", status="ACTIVE"),
                Organization(id="ORG-REGULATOR", code="ORG-REGULATOR", name="监管组织", organization_type="regulator", status="ACTIVE"),
                User(username="v30_admin", password_hash=hash_password("password123"), role="regulator",
                     regulator_scope="super_admin", organization_id="ORG-REGULATOR", approved=True),
            User(username="v30_mfg", password_hash=hash_password("password123"), role="enterprise",
                 enterprise_id="ENT_MFG", enterprise_name="制造企业", organization_id="ORG-MANUFACTURER", supply_chain_role="battery_manufacturer", approved=True),
            User(username="v30_material", password_hash=hash_password("password123"), role="enterprise",
                 enterprise_id="ENT_MAT", enterprise_name="材料企业", supply_chain_role="material_supplier", approved=True),
            User(username="v30_material_peer", password_hash=hash_password("password123"), role="enterprise",
                 enterprise_id="ENT_MAT_PEER", enterprise_name="同行材料企业", supply_chain_role="material_supplier", approved=True),
            User(username="v30_logistics", password_hash=hash_password("password123"), role="enterprise",
                 enterprise_id="ENT_LOG", enterprise_name="物流企业", supply_chain_role="logistics_provider", approved=True),
            User(username="v30_operator", password_hash=hash_password("password123"), role="enterprise",
                 enterprise_id="ENT_OPS", enterprise_name="运营企业", supply_chain_role="operating_enterprise", approved=True),
            Battery(battery_id=battery_id, passport_owner_enterprise_id="ENT_MFG", battery_type="LFP",
                    capacity_kwh=60, total_carbon_kg=3600, carbon_per_kwh=60,
                    stage_assignments={
                        "material_supplier": "ENT_MAT",
                        "logistics_provider": "ENT_LOG",
                        "operating_enterprise": "ENT_OPS",
                    }),
                CertificateRequest(user_id=2, enterprise_id="ENT_MFG", battery_id=battery_id,
                                   battery_type="LFP", status="pending",
                                   battery_data={"C_cradle_to_gate": 3600, "carbon_per_kWh": 60,
                                                 "green_grade": "A", "green_label": "绿色领先", "capacity_kwh": 60,
                                                 "methodology_version": "CCF-2026.2", "methodology_basis": "GB/T 24067-2024",
                                                 "methodology_boundary": "cradle-to-gate", "factor_catalog_version": "EF-PUBLIC-2026.1",
                                                 "factor_snapshot": [{"source": "test"}], "activity_data_complete": True,
                                                 "rule_conformity": {"is_conforming": True, "reasons": []},
                                                 "evidence_reference": "MES-V30-001"}),
            SupplyChainRecord(id="manufacturing-record", battery_id=battery_id, stage="MANUFACTURING",
                              stage_order=20, enterprise_id="ENT_MFG", organization_name="制造企业",
                              grade="A", compliant=True, data_hash="a" * 64,
                              private_data={"declared_carbon_kg": 3600}, status="approved"),
        ])
        db.commit()

    certificate = tmp_path / "certificate.pdf"
    monkeypatch.setattr(main, "generate_certificate", lambda **_kwargs: (certificate.write_bytes(b"v30-pdf") and str(certificate)))
    patch_signing_service(monkeypatch)
    with Session() as db:
        register_signing_keys(db)
        manufacturer = db.query(User).filter_by(username="v30_mfg").one()
        carbon = CarbonEvidenceBuilder().build(
            db, user=manufacturer, battery_id=battery_id,
            specification={"materials": {"lithium_carbonate": "1"}},
            calculation={
                "methodology_version": "CCF-2026.2", "methodology_basis": "GB/T 24067-2024",
                "methodology_boundary": "cradle-to-gate", "factor_catalog_version": "EF-PUBLIC-2026.1",
                "rule_set_digest": "sha256:" + "3" * 64,
                "rule_conformity": {"is_conforming": True},
                "factor_snapshot": [{"material": "lithium_carbonate", "id": "F-LI-1", "factor": "9", "unit": "kgCO2e/kg", "version": "EF-PUBLIC-2026.1"}],
                "C1_raw_material": "1", "C2_material_prep": "2", "C3_cell_manufacturing": "3",
                "C4_pack_assembly": "4", "C5_distribution": "5", "C6_use_phase": "6", "C7_end_of_life": "7",
                "C_cradle_to_gate": "3600", "C_cradle_to_grave": "3600", "carbon_per_kWh": "60",
            }, operation_id=f"carbon.calculation:{battery_id}")
        attest_package(db, carbon, router=main._evidence_signer_router())
        request = db.query(CertificateRequest).filter_by(battery_id=battery_id).one()
        request.battery_data = {**request.battery_data, "carbon_evidence_package_id": carbon.package_id,
                                    "rule_conformity": {"is_conforming": True, "reasons": []}}
        db.commit()
        creation = prepare_operation(
            db=db, operator_id=2, passport_id=battery_id,
            role="battery_manufacturer", event_type="passport.create",
            next_state="MANUFACTURED", evidence={"fixture": "v30"},
            operation_id=f"passport.create:{battery_id}",
        )
        creation.status = "confirmed"
        db.add(creation)
        db.commit()

    def override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(main.app) as client:
            assume_user(client, Session, "v30_material_peer")
            unassigned_submit = client.post("/api/enterprise/supply-chain/records", headers=csrf(client), json={
                "battery_id": battery_id, "declared_carbon_kg": 260,
                "activity_data": {"material_batch": "FORGED-001"},
            })
            assert unassigned_submit.status_code == 403

            assume_user(client, Session, "v30_material")
            material_submit = client.post("/api/enterprise/supply-chain/records", headers=csrf(client), json={
                "battery_id": battery_id, "declared_carbon_kg": 280,
                "activity_data": {"material_batch": "MAT-001"}, "evidence_reference": "ERP-MAT-001",
            })
            assert material_submit.status_code == 200
            assert material_submit.json()["data"]["private_data"]["declared_carbon_kg"] == 280
            with Session() as db:
                db.add(SupplyChainRecord(
                    id="peer-material-record", battery_id=battery_id, stage="MATERIAL_SUPPLY",
                    stage_order=10, enterprise_id="ENT_MAT_PEER", organization_name="同行材料企业",
                    grade="A", compliant=True, data_hash="c" * 64,
                    private_data={"declared_carbon_kg": 260}, status="approved",
                ))
                db.commit()
            material_visible = client.get(
                f"/api/enterprise/supply-chain/records?battery_id={battery_id}"
            ).json()["data"]["records"]
            assert {item["stage"] for item in material_visible} == {"MATERIAL_SUPPLY"}
            assert {item["enterprise_id"] for item in material_visible} == {"ENT_MAT"}
            manufacturer_only = client.post("/api/enterprise/battery/upload", headers=csrf(client), json={
                "battery_type": "LFP", "capacity_kwh": 60,
            })
            assert manufacturer_only.status_code == 403

            assume_user(client, Session, "v30_logistics")
            blocked = client.post("/api/enterprise/supply-chain/records", headers=csrf(client), json={
                "battery_id": battery_id, "declared_carbon_kg": 45, "activity_data": {},
            })
            assert blocked.status_code == 409
            assert "尚未由监管签发" in blocked.json()["detail"]

            assume_user(client, Session, "v30_admin")
            regulator_batteries = client.get("/api/regulator/batteries").json()
            pending_certificates = client.get("/api/regulator/pending-certificates").json()
            assert sensitive_paths(regulator_batteries) == []
            assert sensitive_paths(pending_certificates) == []
            with Session() as db:
                certificate_request = db.query(CertificateRequest).filter_by(battery_id=battery_id).one()
                request_id = certificate_request.id
                material_record = db.query(SupplyChainRecord).filter_by(
                    stage="MATERIAL_SUPPLY", enterprise_id="ENT_MAT"
                ).one()
                material_id = material_record.id
            assert client.post(
                f"/api/regulator/supply-chain/records/{material_id}/audit", headers=csrf(client),
                json={"action": "approve", "comment": "上游声明通过"},
            ).status_code == 200
            approval = client.post("/api/regulator/audit-certificate", headers=csrf(client), json={
                "request_id": request_id, "action": "approve", "comment": "等级与证明通过",
            })
            assert approval.status_code == 200
            with Session() as db:
                issued = db.query(CertificateRequest).filter_by(battery_id=battery_id).one()
                request_id = issued.id
                assert issued.status == "pending_chain"
                version = db.query(CertificateVersion).filter_by(request_id=request_id).one()
                certificate_operation = db.get(SignedBusinessOperation, version.chain_operation_id)
                version.status = "active"
                certificate_operation.status = "confirmed"
                issued.status = "approved"
                db.commit()
            signed_public = client.get(f"/api/public/verify/{battery_id}")
            assert signed_public.status_code == 200
            assert signed_public.json()["data"]["authenticity"]["signature_valid"] is True

            assume_user(client, Session, "v30_material")
            frozen_passport = client.get(
                f"/api/enterprise/passports?search={battery_id}"
            ).json()["data"]["items"][0]
            assert frozen_passport["collaboration_ready"] is False
            assert "已冻结" in frozen_passport["collaboration_block_reason"]

            assume_user(client, Session, "v30_logistics")
            not_activated = client.post("/api/enterprise/supply-chain/records", headers=csrf(client), json={
                "battery_id": battery_id, "declared_carbon_kg": 45, "activity_data": {},
            })
            assert not_activated.status_code == 409
            assert "激活流转" in not_activated.json()["detail"]

            assume_user(client, Session, "v30_mfg")
            activated = client.post(
                f"/api/enterprise/passports/{battery_id}/activate-label", headers=csrf(client)
            )
            assert activated.status_code == 200
            assert activated.json()["data"]["label_activated_at"]

            assume_user(client, Session, "v30_logistics")
            logistics_submit = client.post("/api/enterprise/supply-chain/records", headers=csrf(client), json={
                "battery_id": battery_id, "declared_carbon_kg": 45,
                "activity_data": {"distance_km": 800}, "evidence_reference": "TMS-001",
            })
            assert logistics_submit.status_code == 200
            logistics_id = logistics_submit.json()["data"]["id"]
            active_tasks = client.get("/api/enterprise/passports?scope=active").json()["data"]
            assert active_tasks["total"] == 1
            assert active_tasks["items"][0]["battery_id"] == battery_id
            assert active_tasks["items"][0]["collaboration_ready"] is False
            duplicate = client.post("/api/enterprise/supply-chain/records", headers=csrf(client), json={
                "battery_id": battery_id, "declared_carbon_kg": 46,
                "activity_data": {"distance_km": 810}, "evidence_reference": "TMS-002",
            })
            assert duplicate.status_code == 409
            logistics_visible = client.get(
                f"/api/enterprise/supply-chain/records?battery_id={battery_id}"
            ).json()["data"]["records"]
            assert {item["stage"] for item in logistics_visible} == {
                "MATERIAL_SUPPLY", "MANUFACTURING", "LOGISTICS",
            }
            assert [item for item in logistics_visible if "private_data" in item][0]["stage"] == "LOGISTICS"

            assume_user(client, Session, "v30_operator")
            blocked_operator = client.post("/api/enterprise/supply-chain/records", headers=csrf(client), json={
                "battery_id": battery_id, "declared_carbon_kg": 90, "activity_data": {},
            })
            assert blocked_operator.status_code == 409
            assert "上一生命周期阶段" in blocked_operator.json()["detail"]

            assume_user(client, Session, "v30_admin")
            assert client.post(
                f"/api/regulator/supply-chain/records/{logistics_id}/audit", headers=csrf(client),
                json={"action": "approve", "comment": "物流阶段通过"},
            ).status_code == 200
            workflow = client.get(f"/api/regulator/passports/{battery_id}/workflow").json()["data"]
            assert workflow["certificate_reviewed_at"] and workflow["label_activated_at"]
            assert sensitive_paths(workflow) == []

            assume_user(client, Session, "v30_operator")
            operator_submit = client.post("/api/enterprise/supply-chain/records", headers=csrf(client), json={
                "battery_id": battery_id, "declared_carbon_kg": 90, "activity_data": {"cycles": 300},
            })
            assert operator_submit.status_code == 200
            visible = client.get(f"/api/enterprise/supply-chain/records?battery_id={battery_id}").json()["data"]["records"]
            assert {item["stage"] for item in visible} == {"MATERIAL_SUPPLY", "MANUFACTURING", "LOGISTICS", "OPERATION"}
            assert [item for item in visible if "private_data" in item][0]["stage"] == "OPERATION"

            assume_user(client, Session, "v30_logistics")
            assert client.get("/api/enterprise/passports?scope=active").json()["data"]["total"] == 0
            history = client.get("/api/enterprise/passports?scope=history").json()["data"]
            assert history["total"] == 1
            assert history["items"][0]["battery_id"] == battery_id

            public = client.get(f"/api/public/verify/{battery_id}").json()["data"]
            assert sensitive_paths(public) == []
            assert {item["stage"] for item in public["trace"]["participants"]} >= {"材料供应", "电池制造", "物流运输"}

            assume_user(client, Session, "v30_mfg")
            certificate.write_bytes(b"tampered-pdf")
            assert client.get(f"/api/certificate/download/{request_id}").status_code == 409
    finally:
        main.app.dependency_overrides.clear()


def test_registration_captures_supply_chain_identity(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'registration.db'}", connect_args={"check_same_thread": False}
    )
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(engine)

    def override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(main.app) as client:
            response = client.post("/api/auth/register", json={
                "username": "role_test_registration", "password": "registration123",
                "enterprise_name": "角色测试企业", "contact_email": "role@example.test",
                "supply_chain_role": "recycler",
            })
            assert response.status_code == 200
            assert response.json()["data"]["supply_chain_role"] == "recycler"
    finally:
        main.app.dependency_overrides.clear()
