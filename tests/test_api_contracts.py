from pathlib import Path
import sys
import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))

import main  # noqa: E402
from auth import hash_password  # noqa: E402
from database import get_db  # noqa: E402
from models import (AuditLog, Base, Battery, CarbonBlock, CertificateRequest, CertificateVersion,
                    EvidenceItem, EvidencePackage,
                    EmissionFactor,
                    ChainAnchor, Organization, SignedBusinessOperation, SupplyChainRecord, User)  # noqa: E402
from conformity import rule_conformity, stage_rule_conformity  # noqa: E402
from signing_helpers import patch_signing_service, register_signing_keys  # noqa: E402

app = main.app


def login(client: TestClient, username: str, password: str) -> dict:
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200
    payload = response.json()
    assert payload["success"] is True
    return payload["data"]


def csrf(client: TestClient) -> dict:
    return {"X-CSRF-Token": client.cookies.get("carbonchain_csrf")}


def test_health_is_public_and_reports_version():
    with TestClient(app) as client:
        response = client.get("/api/health")
        assert response.status_code == 200
        assert f"v{main.APP_VERSION}" in response.json()["data"]["service"]
        session = client.get("/api/auth/session")
        assert session.status_code == 200
        assert session.json()["data"]["user"] is None


def test_production_startup_does_not_run_demo_data_writers(monkeypatch):
    calls = []
    monkeypatch.setattr(main, "IS_PRODUCTION", True)
    for name in (
        "ensure_simulated_context",
        "sync_demo_location_defaults",
        "ensure_stage_assignments",
        "ensure_public_factor_catalog",
    ):
        monkeypatch.setattr(main, name, lambda *args, _name=name: calls.append(_name))

    main.startup()
    assert calls == []


def test_region_catalog_and_code_based_registration():
    with TestClient(app) as client:
        provinces = client.get("/api/regions").json()["data"]
        assert provinces["version"] == "CN-2026.1"
        assert any(item["code"] == "320000" for item in provinces["items"])
        cities = client.get("/api/regions?parent_code=320000").json()["data"]["items"]
        assert any(item["code"] == "320400" for item in cities)
        response = client.post("/api/auth/register", json={
            "username": "region_contract_user", "password": "regioncontract123",
            "enterprise_name": "行政区测试企业", "province_code": "320000",
            "city_code": "320400", "district_code": "320411",
        })
        assert response.status_code == 200
        registered_session = main.SessionLocal()
        try:
            registered = registered_session.query(User).filter_by(username="region_contract_user").one()
            organization = registered_session.get(Organization, registered.organization_id)
            assert organization is not None
            assert organization.code == "ORG-MANUFACTURER"
        finally:
            registered_session.close()


def test_sensitive_aggregate_endpoints_require_authentication():
    with TestClient(app) as client:
        for path in (
            "/api/dashboard", "/api/system/status", "/api/batteries",
            "/api/regulator/blockchain/operations",
        ):
            assert client.get(path).status_code == 401


def test_certificate_review_queue_separates_actionable_and_rejected_records():
    with TestClient(app) as client:
        login(client, "admin", "123456")
        pending = client.get("/api/regulator/pending-certificates")
        rejected = client.get("/api/regulator/rejected-certificates")
        assert pending.status_code == 200
        assert rejected.status_code == 200
        assert all(item["status"] == "pending" for item in pending.json()["data"])
        assert all(item["status"] == "rejected" for item in rejected.json()["data"])
        assert all(item["compliance"] == "non_compliant" for item in rejected.json()["data"])


def test_only_issued_certificates_can_be_revoked():
    with TestClient(app) as client:
        login(client, "admin", "123456")
        rejected = client.get("/api/regulator/rejected-certificates").json()["data"]
        assert rejected
        response = client.post(
            f"/api/regulator/revoke-certificate/{rejected[0]['id']}",
            headers=csrf(client),
        )
        assert response.status_code == 409


def test_regulator_read_queues_follow_role_permissions():
    with TestClient(app) as client:
        login(client, "admin1", "123456")
        assert client.get("/api/regulator/pending-certificates").status_code == 200
        assert client.get("/api/regulator/supply-chain/records").status_code == 403

        login(client, "admin2", "123456")
        assert client.get("/api/regulator/pending-certificates").status_code == 403
        assert client.get("/api/regulator/supply-chain/records").status_code == 200


def test_compliance_is_evidence_based_and_independent_of_performance_band():
    complete = {
        "methodology_version": "CCF-2026.2",
        "methodology_basis": "GB/T 24067-2024",
        "methodology_boundary": "cradle-to-gate",
        "factor_catalog_version": "EF-PUBLIC-2026.1",
        "factor_snapshot": [{"source": "catalog"}],
        "evidence_reference": "MES-001",
        "activity_data_complete": True,
        "capacity_kwh": 50,
        "C_cradle_to_gate": 6000,
        "carbon_per_kWh": 120,
        "green_grade": "D",
    }
    assert rule_conformity(complete)["is_conforming"] is True
    assert stage_rule_conformity({"declared_carbon_kg": 10, "activity_data": {"meter": 1}, "evidence_reference": "MES-001"}) is True
    complete["evidence_reference"] = ""
    assert rule_conformity(complete)["is_conforming"] is False


def test_regulator_map_does_not_fabricate_enterprise_coordinates():
    with TestClient(app) as client:
        login(client, "admin", "123456")
        payload = client.get("/api/regulator/map").json()["data"]
        assert payload["locations"]
        assert all(item["lon"] is None and item["lat"] is None for item in payload["locations"])
        assert all(item["geo_precision"] in {"district_label", "unknown"} for item in payload["locations"])


def test_role_and_tenant_boundaries():
    with TestClient(app) as client:
        login(client, "mfg01", "test-enterprise-123456")
        assert client.get("/api/regulator/batteries").status_code == 403
        assert client.get("/api/regulator/blockchain/operations").status_code == 403
        own = client.get("/api/enterprise/batteries/paged?page_size=1").json()["data"]
        assert own["total"] >= len(own["items"]) > 0
        own_id = own["items"][0]["battery_id"]
        assert len(own_id) == 20 and own_id.isalnum()
        login(client, "mfg02", "test-enterprise-123456")
        foreign_id = client.get("/api/enterprise/batteries/paged?page_size=1").json()["data"]["items"][0]["battery_id"]
        login(client, "mfg01", "test-enterprise-123456")
        foreign = client.get(f"/api/chain/{foreign_id}")
        assert foreign.status_code == 403
        login(client, "admin", "123456")
        assert client.get("/api/dashboard").status_code == 200
        operations = client.get("/api/regulator/blockchain/operations")
        assert operations.status_code == 200
        assert operations.json()["data"]["network"]["mode"] == "disabled"


def test_fresh_seed_does_not_present_prepared_certificate_as_issued():
    with TestClient(app) as client:
        login(client, "mfg01", "test-enterprise-123456")
        certificates = client.get("/api/enterprise/certificates/paged?page_size=1").json()["data"]["items"]
        assert certificates and all(item["status"] != "approved" for item in certificates)


def test_cookie_authenticated_writes_require_csrf():
    with TestClient(app) as client:
        login(client, "mfg01", "test-enterprise-123456")
        assert client.delete("/api/enterprise/battery/not-found").status_code == 403


def test_public_verification_rejects_unsigned_prepared_certificate():
    with TestClient(app) as client:
        login(client, "mfg03", "test-enterprise-123456")
        prepared = client.get("/api/enterprise/certificates/paged?page_size=20").json()["data"]["items"][0]
        response = client.get(f"/api/public/verify/{prepared['certificate_serial']}")
        assert response.status_code == 409
        assert "非对称签名" in response.json()["detail"]


def test_enterprise_dashboard_uses_full_dataset_aggregates():
    with TestClient(app) as client:
        login(client, "mfg01", "test-enterprise-123456")
        dashboard = client.get("/api/enterprise/dashboard")
        assert dashboard.status_code == 200
        data = dashboard.json()["data"]
        assert data["total_batteries"] > 0
        assert data["approved_certificates"] >= 0
        assert data["pending_certificates"] >= 0
        assert data["avg_carbon_per_kwh"] > 0


def test_production_regulator_dashboard_reads_precomputed_snapshot(monkeypatch):
    class QueryMustNotRun:
        def query(self, *_args, **_kwargs):
            raise AssertionError("cached dashboard request queried the database")

    snapshot = {
        "total_batteries": 840,
        "total_enterprises": 18,
        "approved_certificates": 800,
        "generated_at": "2026-09-15T00:00:00+00:00",
    }
    monkeypatch.setattr(main, "IS_PRODUCTION", True)
    main._publish_regulator_dashboard_snapshot(snapshot)

    response = main.dashboard(user=None, db=QueryMustNotRun())

    assert response["data"] == snapshot
    assert response["data"] is not snapshot


def test_downstream_dashboard_uses_full_dataset_not_current_page():
    with TestClient(app) as client:
        login(client, "material01", "test-enterprise-123456")
        dashboard = client.get("/api/enterprise/dashboard")
        assert dashboard.status_code == 200
        data = dashboard.json()["data"]
        page = client.get("/api/enterprise/passports?page=1&page_size=1&scope=all")
        assert page.status_code == 200
        page_data = page.json()["data"]
        assert data["total_batteries"] == page_data["total"]
        assert data["total_batteries"] > len(page_data["items"])
        assert "approved_stage_records" in data
        assert "pending_stage_records" in data


def test_regulator_scope_permissions_and_mfa_boundaries():
    with TestClient(app) as client:
        cert_user = login(client, "admin1", "123456")["user"]
        assert cert_user["regulator_scope"] == "certificate_auditor"
        assert "certificate:audit" in cert_user["permissions"]
        assert "lifecycle:audit" not in cert_user["permissions"]
        assert client.post(
            "/api/regulator/supply-chain/records/not-found/audit",
            headers=csrf(client),
            json={"action": "approve", "comment": "scope test"},
        ).status_code == 403
        assert client.post(
            "/api/regulator/blockchain/outbox/not-found/retry",
            headers=csrf(client),
        ).status_code == 403
        assert client.get("/api/regulator/accounts").status_code == 403

        life_user = login(client, "admin2", "123456")["user"]
        assert life_user["regulator_scope"] == "lifecycle_auditor"
        assert "lifecycle:audit" in life_user["permissions"]
        assert "certificate:audit" not in life_user["permissions"]
        assert client.post(
            "/api/regulator/audit-certificate",
            headers=csrf(client),
            json={"request_id": 1, "action": "approve", "comment": "scope test"},
        ).status_code == 403
        assert client.post(
            "/api/regulator/approve-enterprise/1?action=approve",
            headers=csrf(client),
        ).status_code == 403

        admin_user = login(client, "admin", "123456")["user"]
        assert admin_user["regulator_scope"] == "super_admin"
        assert "regulator:manage" in admin_user["permissions"]
        assert admin_user["mfa_setup_required"] is False
        assert client.get("/api/regulator/accounts").status_code == 200
        fixture_db = main.SessionLocal()
        fixture_db.query(User).filter(User.username == "mfg01").update({"is_demo_account": True})
        fixture_db.commit()
        fixture_db.close()
        enterprises = client.get("/api/regulator/enterprises")
        assert enterprises.status_code == 200
        demo = next(item for item in enterprises.json()["data"] if item["username"] == "mfg01")
        assert demo["demo_password"] == "demo123456"

        admin1 = login(client, "admin1", "123456")["user"]
        assert client.get("/api/regulator/enterprises").status_code == 403


def test_regulator_enterprise_counts_use_opaque_passport_owner():
    with main.SessionLocal() as db:
        battery = Battery(
            battery_id="WMLjayzZxJpYACzDEKJv", passport_owner_enterprise_id="MFG_001",
            battery_type="LFP", capacity_kwh=60, total_carbon_kg=3000,
            carbon_per_kwh=50, valid_years=6, data_quality="test_fixture",
            source_type="test_fixture", verification_level="offchain_reviewed",
        )
        db.add(battery)
        db.commit()
        try:
            with TestClient(app) as client:
                login(client, "admin", "123456")
                response = client.get("/api/regulator/enterprises")
                assert response.status_code == 200
                row = next(item for item in response.json()["data"] if item["enterprise_id"] == "MFG_001")
                assert row["battery_count"] >= 1
        finally:
            db.delete(battery)
            db.commit()


def test_public_factor_catalog_is_super_admin_only_and_traceable():
    with TestClient(app) as client:
        login(client, "admin1", "123456")
        assert client.get("/api/regulator/public-factor-catalog").status_code == 403

        login(client, "admin", "123456")
        response = client.get("/api/regulator/public-factor-catalog")
        assert response.status_code == 200
        factors = response.json()["data"]
        by_material = {factor["material"]: factor for factor in factors}
        for material in ("china_grid_2024", "road_transport"):
            factor = by_material[material]
            assert factor["source_url"].startswith("https://")
            assert factor["quality_level"] == "official-public"
            assert factor["version"] == "EF-PUBLIC-2026.1"


def test_new_passport_captures_public_factor_snapshot(monkeypatch):
    patch_signing_service(monkeypatch)
    with main.SessionLocal() as db:
        register_signing_keys(db)
    with TestClient(app) as client:
        login(client, "mfg01", "test-enterprise-123456")
        response = client.post("/api/enterprise/battery/upload", headers=csrf(client), json={
            "battery_type": "LFP", "capacity_kwh": "60", "valid_years": 6,
            "materials": {"lithium_carbonate": "30", "graphite_anode": "50"},
            "manufacturing": {"electricity_kwh": "2200", "direct_kg": "0"},
            "transport": {"raw_distance_km": "500", "raw_weight_t": "0.5"},
        })
        assert response.status_code == 200
        result = response.json()["data"]["carbon_result"]
        assert result["factor_catalog_version"] == "EF-PUBLIC-2026.1"
        assert result["factor_snapshot"]
        assert {row["material"] for row in result["factor_snapshot"]} >= {
            "china_grid_2024", "road_transport", "lithium_carbonate", "graphite_anode"
        }


@pytest.mark.parametrize("field_path", [
    ("capacity_kwh",),
    ("materials", "lithium_carbonate"),
    ("materials", "graphite_anode"),
    ("materials", "cobalt_sulfate"),
    ("materials", "nickel_sulfate"),
    ("manufacturing", "material_prep_electricity_kwh"),
    ("manufacturing", "material_prep_direct_kg"),
    ("manufacturing", "cell_electricity_kwh"),
    ("manufacturing", "electricity_kwh"),
    ("manufacturing", "cell_direct_kg"),
    ("manufacturing", "direct_kg"),
    ("transport", "raw_distance_km"),
    ("transport", "distance_km"),
    ("transport", "raw_weight_t"),
    ("transport", "weight_t"),
    ("transport", "fin_distance_km"),
    ("transport", "fin_weight_t"),
    ("usage", "total_charge_kwh"),
    ("usage", "efficiency"),
    ("usage", "lifetime_cycles"),
    ("recycling", "energy_kwh"),
    ("recycling", "recovery_rate"),
])
@pytest.mark.parametrize("negative_value", ["-1", "-0.000001", -1, -0.000001])
def test_battery_upload_rejects_negative_physical_quantities(field_path, negative_value):
    payload = {
        "battery_type": "LFP", "capacity_kwh": "60", "valid_years": 6,
        "materials": {"lithium_carbonate": "30"},
        "manufacturing": {"electricity_kwh": "2200"},
        "transport": {"raw_distance_km": "500", "raw_weight_t": "0.5"},
        "usage": {}, "recycling": {},
    }
    target = payload
    for segment in field_path[:-1]:
        target = target[segment]
    target[field_path[-1]] = negative_value
    with TestClient(app) as client:
        login(client, "mfg01", "test-enterprise-123456")
        with main.SessionLocal() as db:
            tracked = (Battery, CarbonBlock, CertificateRequest, SupplyChainRecord,
                       SignedBusinessOperation, AuditLog, EvidencePackage, EvidenceItem)
            before = {model: db.query(model).count() for model in tracked}
        response = client.post("/api/enterprise/battery/upload", headers=csrf(client), json=payload)
        with main.SessionLocal() as db:
            after = {model: db.query(model).count() for model in tracked}
    assert response.status_code == 422
    assert after == before, response.text


def test_successful_demo_account_switching_does_not_trigger_login_rate_limit():
    accounts = [
        ("admin", "123456"),
        ("admin1", "123456"),
        ("admin2", "123456"),
        *[(f"mfg{i:02d}", "test-enterprise-123456") for i in range(1, 4)],
        *[(f"material{i:02d}", "test-enterprise-123456") for i in range(1, 4)],
        *[(f"logistics{i:02d}", "test-enterprise-123456") for i in range(1, 4)],
        *[(f"operator{i:02d}", "test-enterprise-123456") for i in range(1, 4)],
        *[(f"secondlife{i:02d}", "test-enterprise-123456") for i in range(1, 4)],
        *[(f"recycler{i:02d}", "test-enterprise-123456") for i in range(1, 4)],
    ]
    with TestClient(app) as client:
        for username, password in accounts:
            assert client.post(
                "/api/auth/login", json={"username": username, "password": password}
            ).status_code == 200


def test_repeated_failed_login_for_same_username_is_rate_limited():
    with TestClient(app) as client:
        for _ in range(10):
            assert client.post(
                "/api/auth/login",
                json={"username": "rate_limit_unique_user", "password": "wrong-password"},
            ).status_code == 401
        assert client.post(
            "/api/auth/login",
            json={"username": "rate_limit_unique_user", "password": "wrong-password"},
        ).status_code == 429


def test_upload_review_and_public_verification_workflow_isolated(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'workflow.db'}", connect_args={"check_same_thread": False}
    )
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    patch_signing_service(monkeypatch)
    with TestingSession() as db:
        db.add_all([
                Organization(id="ORG-MANUFACTURER", code="ORG-MANUFACTURER", name="测试制造组织", organization_type="manufacturer", status="ACTIVE"),
                Organization(id="ORG-REGULATOR", code="ORG-REGULATOR", name="测试监管组织", organization_type="regulator", status="ACTIVE"),
                User(username="workflow_ent", password_hash=hash_password("workflow123"), role="enterprise",
                     enterprise_id="ENT_TEST", enterprise_name="流程测试企业", organization_id="ORG-MANUFACTURER", approved=True),
                User(username="workflow_admin", password_hash=hash_password("workflow123"), role="regulator",
                     regulator_scope="certificate_auditor", organization_id="ORG-REGULATOR", approved=True),
                User(username="workflow_material", password_hash=hash_password("workflow123"), role="enterprise",
                     enterprise_id="ENT_MATERIAL_TEST", enterprise_name="流程材料企业",
                     supply_chain_role="material_supplier", approved=True),
                EmissionFactor(material="lithium_carbonate", factor=9, unit="kgCO2e/kg", source="test", category="material", is_public=True),
                EmissionFactor(material="graphite_anode", factor=3, unit="kgCO2e/kg", source="test", category="material", is_public=True),
        ])
        db.commit()
        register_signing_keys(db)

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    certificate = tmp_path / "certificate.pdf"
    monkeypatch.setattr(main, "generate_certificate", lambda **_kwargs: (certificate.write_bytes(b"test-pdf") and str(certificate)))
    app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(app) as client:
            login(client, "workflow_ent", "workflow123")
            upload = client.post("/api/enterprise/battery/upload", headers=csrf(client), json={
                "battery_type": "LFP", "capacity_kwh": "60", "valid_years": 6,
                "materials": {"lithium_carbonate": "30", "graphite_anode": "50"},
                "manufacturing": {"electricity_kwh": "2200", "direct_kg": "0"},
                "transport": {"raw_distance_km": "500", "fin_distance_km": "800", "raw_weight_t": "0.5", "fin_weight_t": "0.5"},
                "usage": {"total_charge_kwh": "40000", "efficiency": "0.9", "lifetime_cycles": "1000"},
                "recycling": {"recovery_rate": "0.75", "energy_kwh": "0"},
                "evidence_reference": "MES-WORKFLOW-001",
            })
            assert upload.status_code == 200
            battery_id = upload.json()["data"]["battery_id"]
            with TestingSession() as db:
                request = db.query(CertificateRequest).filter_by(battery_id=battery_id).one()
                assert request.status == "pending"
                assert db.query(CarbonBlock).filter_by(battery_id=battery_id).count() == 1
                db.add(SupplyChainRecord(
                    id="workflow-material-record", battery_id=battery_id,
                    stage="MATERIAL_SUPPLY", stage_order=10,
                    enterprise_id="ENT_MATERIAL_TEST", organization_name="流程材料企业",
                    grade="A", compliant=True, data_hash="b" * 64,
                    private_data={"source": "workflow-test"}, status="approved",
                ))
                db.commit()
                request_id = request.id

            login(client, "workflow_admin", "workflow123")
            approval = client.post("/api/regulator/audit-certificate", headers=csrf(client), json={
                "request_id": request_id, "action": "approve", "comment": "自动化流程核验"
            })
            assert approval.status_code == 200
            assert approval.json()["data"]["status"] == "pending_chain"
            with TestingSession() as db:
                request = db.get(CertificateRequest, request_id)
                version = db.query(CertificateVersion).filter_by(passport_id=battery_id).one()
                operation = db.get(SignedBusinessOperation, version.chain_operation_id)
                request.status = "approved"
                version.status = "active"
                operation.status = "confirmed"
                db.commit()
            inline = client.get(f"/api/certificate/view/{request_id}")
            assert inline.status_code == 200
            assert inline.headers["content-type"].startswith("application/pdf")
            assert "inline" in inline.headers["content-disposition"]
            verified = client.get(f"/api/public/verify/{battery_id}").json()["data"]
            assert verified["verification_status"] == "approved"
            assert verified["trace"]["record_count"] >= 2

            login(client, "workflow_ent", "workflow123")
            non_conforming = client.post("/api/enterprise/battery/upload", headers=csrf(client), json={
                "battery_type": "LFP", "capacity_kwh": "61", "valid_years": 6,
                "materials": {"lithium_carbonate": "31", "graphite_anode": "51"},
                "manufacturing": {"electricity_kwh": "2300", "direct_kg": "0"},
                "transport": {"raw_distance_km": "510", "raw_weight_t": "0.5"},
            })
            assert non_conforming.status_code == 200
            assert non_conforming.json()["data"]["certificate_status"] == "rejected"
            assert non_conforming.json()["data"]["rule_conformity"]["is_conforming"] is False
            with TestingSession() as db:
                rejected = db.query(CertificateRequest).filter_by(
                    battery_id=non_conforming.json()["data"]["battery_id"]
                ).one()
                assert rejected.status == "rejected"
                assert "evidence_reference_missing" in rejected.battery_data["rule_conformity"]["reasons"]
    finally:
        app.dependency_overrides.clear()
