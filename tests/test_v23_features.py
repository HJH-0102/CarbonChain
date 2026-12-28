from pathlib import Path
import sys

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))

from intelligence import analysis_payload, analyze_battery, ensure_simulated_context, manufacturing_context  # noqa: E402
from mfa import consume_recovery_code, encrypt_secret, generate_enrollment, generate_recovery_codes, verify_totp  # noqa: E402
from models import (  # noqa: E402
    Base, Battery, CertificateRequest, ConsortiumNode, ConsortiumOrganization, User,
)
import pyotp  # noqa: E402


def test_totp_secret_is_encrypted_and_recovery_codes_are_one_time():
    enrollment = generate_enrollment("security_test")
    encrypted = encrypt_secret(enrollment["secret"])
    assert enrollment["secret"] not in encrypted
    assert verify_totp(encrypted, pyotp.TOTP(enrollment["secret"]).now())
    codes, hashes = generate_recovery_codes()
    accepted, remaining = consume_recovery_code(codes[0], hashes)
    assert accepted and len(remaining) == 7
    accepted_again, _ = consume_recovery_code(codes[0], remaining)
    assert accepted_again is False


def test_manufacturing_context_and_explainable_analysis(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'v23.db'}")
    Session = sessionmaker(bind=engine)
    Base.metadata.create_all(engine)
    with Session() as db:
        db.add(User(
            username="v23-enterprise", password_hash="not-used", role="enterprise",
            enterprise_id="ENT_V23", enterprise_name="智能电池示范企业", approved=True,
        ))
        battery = Battery(
            battery_id="BAT_ENT_V23_001", battery_type="LFP", capacity_kwh=80,
            total_carbon_kg=5600, carbon_per_kwh=70,
            passport_owner_enterprise_id="ENT_V23",
        )
        unowned_battery = Battery(
            battery_id="BAT_UNOWNED_V23_001", battery_type="LFP", capacity_kwh=40,
            total_carbon_kg=2800, carbon_per_kwh=70,
        )
        db.add(battery)
        db.add(unowned_battery)
        db.add(CertificateRequest(
            user_id=1, enterprise_id="ENT_V23", battery_id=battery.battery_id,
            battery_type="LFP", status="approved",
            battery_data={"C_cradle_to_gate": 5600, "carbon_per_kWh": 70, "green_grade": "A"},
        ))
        db.commit()
        ensure_simulated_context(db)
        context = manufacturing_context(db, "ENT_V23")
        assert context["factories"] and context["lines"] and context["suppliers"] and context["batches"]
        assert db.get(Battery, unowned_battery.id).batch_id is None
        db.delete(unowned_battery)
        db.commit()
        run = analyze_battery(db, db.get(Battery, battery.id), "ENT_V23")
        payload = analysis_payload(run)
        assert payload["quality_score"] >= 80
        assert payload["explanation"]["peer_count"] == 1
        assert payload["recommended_scenario"]["optimized_carbon_per_kwh"] < 70


def test_consortium_status_columns_accept_explicit_single_host_state():
    required = len("logical-single-host")
    assert ConsortiumOrganization.__table__.c.status.type.length >= required
    assert ConsortiumNode.__table__.c.status.type.length >= required


def test_relayer_receives_only_required_chain_key():
    compose = (BACKEND.parent / "compose.yaml").read_text(encoding="utf-8")
    relayer = compose.split("  relayer:\n", 1)[1].split("\n  validator-regulator:", 1)[0]
    assert "/run/relayer/relayer.key:ro" in relayer
    assert "relayer_worker" in relayer
    assert "organization-keys" not in relayer
