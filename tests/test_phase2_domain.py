"""Isolated Phase 2 domain checks.

These tests exercise model/service semantics without production services. PostgreSQL
constraints and trigger behavior are covered only by the dedicated PG16 gate.
"""
import pytest
import sys
import json
from pathlib import Path
from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from database import Base
from backend.evidence.domain import (
    add_evidence_item,
    create_evidence_package,
    create_evidence_schema,
    create_evidence_series,
    prepare_evidence_package,
)
from backend.evidence.adapters import CarbonEvidenceBuilder, LifecycleEvidenceBuilder
from backend.evidence.adapters import CertificateEvidenceProjectionService
from types import SimpleNamespace
from backend.evidence.profiles import profile_digest, validate_profile_items
from backend.evidence.errors import EvidenceProtocolError, SchemaValidationError
from backend.evidence.fixtures import carbon_schema
from backend.evidence.schema import schema_digest
from models import EvidencePackage, Organization, User


@pytest.fixture
def db(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'phase2.db'}")
    @event.listens_for(engine, "connect")
    def _enable_foreign_keys(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    with Session() as session:
        yield session
    engine.dispose()


def _context(db):
    organization = Organization(
        id="ORG-TEST-UUID", code="ORG-MANUFACTURER", name="Test manufacturer",
        organization_type="manufacturer", status="ACTIVE",
    )
    db.add(organization)
    db.flush()
    user = User(
        username="phase2-user", password_hash="unused", role="enterprise",
        approved=True, organization_id=organization.id,
    )
    db.add(user)
    db.flush()
    schema = create_evidence_schema(
        db, schema_id="cc-carbon-evidence", schema_version="1",
        definition=carbon_schema(), status="ACTIVE",
    )
    series = create_evidence_series(
        db, subject_type="battery", subject_id="BAT-TEST-001",
        operation_id="OP-TEST-001", operation_type="carbon.calculation",
        created_by_user_id=user.id,
    )
    db.commit()
    return user, schema, series


def _add_items(db, package_id):
    provenance = {
        "source_type": "manual", "source_id": "MES-001",
        "producer_organization_id": "ORG-MANUFACTURER",
        "captured_at": "2026-10-11T03:20:00.000Z",
    }
    add_evidence_item(
        db, package_id=package_id,
        path="/activity/electricity/manufacturing", value_type="decimal",
        value_text="2200.0", unit="kWh", provenance=provenance,
    )
    add_evidence_item(
        db, package_id=package_id,
        path="/results/carbon-intensity", value_type="decimal",
        value_text="39.49", unit="kgCO2e/kWh", provenance=provenance,
    )


def _production_context(db, profile_file="cc-carbon-profile-v1.json", schema_file="cc-carbon-evidence-v2.json"):
    from backend.evidence.domain import create_evidence_profile
    root = Path(__file__).resolve().parents[1]
    profile_def = json.loads((root / "protocol" / "profiles" / profile_file).read_text(encoding="utf-8"))
    schema_def = json.loads((root / "protocol" / "schemas" / schema_file).read_text(encoding="utf-8"))
    profile = create_evidence_profile(db, profile_id=profile_def["profile_id"],
                                      profile_version=profile_def["profile_version"],
                                      definition=profile_def, status="ACTIVE")
    schema = create_evidence_schema(db, schema_id=schema_def["id"], schema_version=schema_def["version"],
                                    definition=schema_def, status="ACTIVE")
    series = create_evidence_series(db, subject_type="battery", subject_id="BAT-PROD-001",
                                    operation_id="OP-PROD-001", operation_type="carbon.calculation")
    return profile, schema, series


def test_p2_01_organization_is_explicit_and_duplicate_code_is_rejected(db):
    _, _, _ = _context(db)
    db.add(Organization(
        id="ORG-SECOND-UUID", code="ORG-MANUFACTURER", name="Duplicate",
        organization_type="manufacturer", status="ACTIVE",
    ))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_p2_02_prepare_persists_protocol_material_and_v2_identity(db):
    _, schema, series = _context(db)
    first = create_evidence_package(
        db, series_id=series.series_id, evidence_version=1,
        schema_fk=schema.id,
    )
    _add_items(db, first.package_id)
    prepared = prepare_evidence_package(db, first.package_id)
    assert prepared.status == "PREPARED"
    assert prepared.package_id != series.series_id
    assert prepared.manifest_digest and len(prepared.manifest_digest) == 32
    assert prepared.leaf_count == 2

    second = create_evidence_package(
        db, series_id=series.series_id, evidence_version=2,
        schema_fk=schema.id, previous_package_id=first.package_id,
        previous_manifest_digest=prepared.manifest_digest,
    )
    assert second.package_id != first.package_id
    assert second.series_id == first.series_id


def test_p2_03_prepare_is_idempotent_and_invalid_prepare_rolls_back(db):
    _, schema, series = _context(db)
    package = create_evidence_package(
        db, series_id=series.series_id, evidence_version=1, schema_fk=schema.id,
    )
    _add_items(db, package.package_id)
    first = prepare_evidence_package(db, package.package_id)
    digest = first.manifest_digest
    second = prepare_evidence_package(db, package.package_id)
    assert second.manifest_digest == digest

    broken = create_evidence_package(
        db, series_id=series.series_id, evidence_version=2, schema_fk=schema.id,
        previous_package_id=package.package_id, previous_manifest_digest=digest,
    )
    add_evidence_item(
        db, package_id=broken.package_id, path="/unknown", value_type="string",
        value_text="x", unit=None, provenance={"source_type": "manual"},
    )
    db.commit()
    with pytest.raises(SchemaValidationError):
        prepare_evidence_package(db, broken.package_id)
    db.expire_all()
    assert db.get(EvidencePackage, broken.package_id).status == "DRAFT"


def test_p2_04_production_creator_requires_explicit_organization(db):
    schema = create_evidence_schema(
        db, schema_id="cc-carbon-evidence", schema_version="1",
        definition=carbon_schema(), status="ACTIVE",
    )
    db.commit()
    with pytest.raises(EvidenceProtocolError):
        create_evidence_series(
            db, subject_type="battery", subject_id="BAT-001",
            operation_id="OP-001", operation_type="carbon.calculation",
            created_by_user_id=99999,
        )


def test_p2_05_schema_digest_is_stable_for_path_order(db):
    definition = carbon_schema()
    reversed_definition = {**definition, "paths": list(reversed(definition["paths"]))}
    assert schema_digest(definition) == schema_digest(reversed_definition)


def test_p2_08_business_profile_digest_and_dynamic_validation(db):
    from backend.evidence.domain import create_evidence_profile
    profile_def = {
        "profile_id": "cc-carbon-profile", "profile_version": "1",
        "schema_id": "cc-carbon-evidence", "schema_version": "1",
        "required_paths": ["/profile/id", "/profile/version", "/profile/digest"],
    }
    profile = create_evidence_profile(db, profile_id="cc-carbon-profile", profile_version="1",
                                     definition=profile_def, status="ACTIVE")
    assert "sha256:" in profile_digest(profile_def)
    p = {"source_type": "manual", "source_id": "x", "producer_organization_id": "ORG-MANUFACTURER",
         "captured_at": "2026-10-11T03:20:00.000Z"}
    items = [
        {"path": "/profile/id", "item": {"value_type": "string", "value": "cc-carbon-profile", "provenance": p}},
        {"path": "/profile/version", "item": {"value_type": "string", "value": "1", "provenance": p}},
        {"path": "/profile/digest", "item": {"value_type": "string", "value": profile_digest(profile_def), "provenance": p}},
    ]
    assert validate_profile_items(profile_def, items) == items


def test_p2_08_production_v2_requires_bound_profile(db):
    _, schema, series = _production_context(db)
    with pytest.raises(EvidenceProtocolError, match="requires an EvidenceProfile"):
        create_evidence_package(db, series_id=series.series_id, evidence_version=1, schema_fk=schema.id)


def test_p2_08_cross_domain_profile_schema_is_rejected(db):
    carbon_profile, _, carbon_series = _production_context(db)
    _, lifecycle_schema, _ = _production_context(
        db, profile_file="cc-lifecycle-profile-v1.json", schema_file="cc-lifecycle-evidence-v2.json"
    )
    with pytest.raises(SchemaValidationError, match="incompatible"):
        create_evidence_package(db, series_id=carbon_series.series_id, evidence_version=1,
                                schema_fk=lifecycle_schema.id, profile_fk=carbon_profile.id)


def test_p2_08_profile_commitment_and_dynamic_collection_fail_closed(db):
    profile, schema, series = _production_context(db)
    p = {"source_type": "manual", "source_id": "x", "producer_organization_id": "ORG-MANUFACTURER",
         "captured_at": "2026-10-11T03:20:00.000Z"}
    package = create_evidence_package(db, series_id=series.series_id, evidence_version=1,
                                      schema_fk=schema.id, profile_fk=profile.id)
    add_evidence_item(db, package_id=package.package_id, path="/profile/id", value_type="string",
                      value_text="wrong-profile", unit=None, provenance=p)
    with pytest.raises(SchemaValidationError):
        prepare_evidence_package(db, package.package_id)
    db.rollback()
    valid_prefix = [
        {"path": "/profile/id", "item": {"value_type": "string", "value": profile.profile_id, "provenance": p}},
        {"path": "/profile/version", "item": {"value_type": "string", "value": "1", "provenance": p}},
        {"path": "/profile/digest", "item": {"value_type": "string", "value": profile_digest(profile.definition_json), "provenance": p}},
    ]
    with pytest.raises(SchemaValidationError):
        validate_profile_items(profile.definition_json, [
            *valid_prefix,
            {"path": "/activity/materials/MAT-001/mass", "item": {"value_type": "decimal", "value": "1", "unit": "kg", "provenance": p}},
        ])


def test_p2_04_decimal_authoritative_path_rejects_float():
    from backend.carbon_calculator import calculator
    with pytest.raises(TypeError):
        calculator.calculate({"capacity_kwh": 50.0})
    result = calculator.calculate({"capacity_kwh": "50", "materials": {"lithium_carbonate": "0.1"}})
    assert result["C_cradle_to_gate"] == result["C_cradle_to_gate"].quantize(__import__("decimal").Decimal("0.000001"))


def test_p2_05_carbon_builder_creates_prepared_package(db):
    user, _, _ = _context(db)
    calculation = {
        "methodology_version": "CCF-2026.1", "methodology_basis": "mass-and-energy",
        "methodology_boundary": "cradle-to-gate", "factor_catalog_version": "EF-PUBLIC-2026.1",
        "rule_conformity": {"is_conforming": True},
        "factor_snapshot": [{"material": "lithium_carbonate", "factor": "9", "unit": "kgCO2e/kg"}],
        "C1_raw_material": "1", "C2_material_prep": "2", "C3_cell_manufacturing": "3",
        "C4_pack_assembly": "4", "C5_distribution": "5", "C6_use_phase": "6", "C7_end_of_life": "7",
        "C_cradle_to_gate": "15", "C_cradle_to_grave": "21", "carbon_per_kWh": "0.15",
    }
    package = CarbonEvidenceBuilder().build(
        db, user=user, battery_id="BAT-P2-001",
        specification={"materials": {"lithium_carbonate": "10"}}, calculation=calculation,
    )
    assert package.status == "PREPARED"
    assert package.manifest_digest and package.leaf_count > 10


def test_p2_06_lifecycle_builder_prepares_without_owner_change(db):
    user, _, _ = _context(db)
    package = LifecycleEvidenceBuilder().build(
        db, user=user, battery_id="BAT-P2-LIFE", stage="transport",
        previous_state="MANUFACTURED", next_state="IN_TRANSIT",
        occurred_at="2026-10-11T03:20:00.000Z", operation_id="life:BAT-P2-LIFE",
        from_organization_id=None, to_organization_id=None,
        reference="LEG-001",
    )
    assert package.status == "PREPARED"
    assert db.get(User, user.id).organization_id == "ORG-TEST-UUID"


def test_p2_07_certificate_projection_references_carbon_manifest(db):
    user, _, _ = _context(db)
    carbon = CarbonEvidenceBuilder().build(
        db, user=user, battery_id="BAT-P2-CERT", specification={"materials": {"lithium_carbonate": "10"}},
        calculation={"methodology_version":"CCF-2026.1", "methodology_basis":"mass-and-energy",
        "methodology_boundary":"cradle-to-gate", "factor_catalog_version":"EF-PUBLIC-2026.1",
        "rule_conformity":{"is_conforming":True}, "factor_snapshot":[{"material":"lithium_carbonate","factor":"9","unit":"kgCO2e/kg"}],
        "C1_raw_material":"1","C2_material_prep":"2","C3_cell_manufacturing":"3","C4_pack_assembly":"4","C5_distribution":"5","C6_use_phase":"6","C7_end_of_life":"7","C_cradle_to_gate":"15","C_cradle_to_grave":"21","carbon_per_kWh":"0.15"},
        operation_id="carbon:BAT-P2-CERT",
    )
    certificate = SimpleNamespace(id=1, battery_id="BAT-P2-CERT", certificate_serial="CERT-1", status="pending")
    package = CertificateEvidenceProjectionService().build(
        db, user=user, certificate=certificate, carbon_package=carbon,
            projected_claims={"carbon_intensity":"0.15", "methodology_id":"ISO-14067",
                              "methodology_version":"CCF-2026.1", "conformity_status":"CONFORMING", "grade":"A"},
        pdf_sha256="sha256:" + "1" * 64, template_digest="sha256:" + "2" * 64,
        operation_id="certificate:BAT-P2-CERT",
    )
    assert package.status == "PREPARED"
