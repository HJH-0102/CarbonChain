import os
import uuid
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from models import CertificateRequest, EvidencePackage, EvidenceItem, User, Organization
from backend.evidence.adapters import CarbonEvidenceBuilder, LifecycleEvidenceBuilder, CertificateEvidenceProjectionService

engine = create_engine(os.environ["CARBONCHAIN_DATABASE_URL"])
Session = sessionmaker(bind=engine)

calculation = {
    "methodology_version":"CCF-2026.1", "methodology_basis":"mass-and-energy", "methodology_boundary":"cradle-to-gate",
    "factor_catalog_version":"EF-PUBLIC-2026.1", "rule_set_digest":"sha256:" + "3" * 64,
    "rule_conformity":{"is_conforming":True}, "factor_snapshot":[{"material":"lithium_carbonate","id":"F-LI-1","factor":"9","unit":"kgCO2e/kg","version":"EF-PUBLIC-2026.1"}],
    "C1_raw_material":"1", "C2_material_prep":"2", "C3_cell_manufacturing":"3", "C4_pack_assembly":"4", "C5_distribution":"5", "C6_use_phase":"6", "C7_end_of_life":"7",
    "C_cradle_to_gate":"15", "C_cradle_to_grave":"21", "carbon_per_kWh":"0.15",
}

with Session() as db:
    org=Organization(id="ORG-P209-ADAPTER", code="ORG-P209-ADAPTER", name="P209 Adapter", organization_type="manufacturer", status="ACTIVE")
    db.add(org); db.flush()
    user=User(username="p209-adapter", password_hash="x", role="enterprise", approved=True, organization_id=org.id)
    db.add(user); db.flush()
    carbon = CarbonEvidenceBuilder().build(db, user=user, battery_id="P209-CARBON", specification={"materials":{"lithium_carbonate":"10"}}, calculation=calculation, operation_id="p209-carbon:"+str(uuid.uuid4()))
    assert carbon.status == "PREPARED"
    lifecycle = LifecycleEvidenceBuilder().build(db, user=user, battery_id="P209-CARBON", stage="transport", previous_state="MANUFACTURED", next_state="IN_TRANSIT", occurred_at="2026-10-11T03:20:00.000Z", operation_id="p209-life:"+str(uuid.uuid4()), reference="LEG-001")
    assert lifecycle.status == "PREPARED"
    cert = CertificateRequest(battery_id="P209-CARBON", certificate_serial="P209-CERT-"+str(uuid.uuid4()), status="pending")
    db.add(cert); db.flush()
    certificate = CertificateEvidenceProjectionService().build(db, user=user, certificate=cert, carbon_package=carbon,
        projected_claims={"carbon_intensity":"0.15", "methodology_id":"ISO-14067", "methodology_version":"CCF-2026.1", "conformity_status":"CONFORMING", "grade":"A"},
        pdf_sha256="sha256:"+"1"*64, template_digest="sha256:"+"2"*64, operation_id="p209-cert:"+str(uuid.uuid4()))
    assert certificate.status == "PREPARED"
    print("P2-09 Carbon/Lifecycle/Certificate success: PASS")

    before = db.query(EvidencePackage).count()
    try:
        CarbonEvidenceBuilder().build(db, user=user, battery_id="P209-FAIL", specification={"materials":{"unknown":"10"}}, calculation=calculation, operation_id="p209-fail:"+str(uuid.uuid4()))
    except Exception:
        db.rollback()
    else:
        raise AssertionError("invalid Carbon flow did not fail")
    assert db.query(EvidencePackage).count() == before
    assert db.query(EvidenceItem).filter(EvidenceItem.package_id.like("%P209-FAIL%")).count() == 0
    print("P2-09 Carbon rollback: PASS")

    before = db.query(EvidencePackage).count()
    try:
        LifecycleEvidenceBuilder().build(db, user=user, battery_id="P209-LIFE-FAIL", stage="transport", previous_state="A", next_state="B", occurred_at="2026-10-11T03:20:17.1234Z", operation_id="p209-life-fail:"+str(uuid.uuid4()), reference="LEG-FAIL")
    except Exception:
        db.rollback()
    else:
        raise AssertionError("invalid Lifecycle flow did not fail")
    assert db.query(EvidencePackage).count() == before
    print("P2-09 Lifecycle rollback: PASS")

    before = db.query(EvidencePackage).count()
    try:
        CertificateEvidenceProjectionService().build(db, user=user, certificate=cert, carbon_package=carbon,
            projected_claims={"carbon_intensity":"999", "methodology_id":"ISO-14067", "methodology_version":"CCF-2026.1", "conformity_status":"CONFORMING", "grade":"A"},
            pdf_sha256="sha256:"+"1"*64, template_digest="sha256:"+"2"*64, operation_id="p209-cert-fail:"+str(uuid.uuid4()))
    except Exception:
        db.rollback()
    else:
        raise AssertionError("invalid Certificate flow did not fail")
    assert db.query(EvidencePackage).count() == before
    print("P2-09 Certificate rollback: PASS")
