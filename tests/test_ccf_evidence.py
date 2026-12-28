"""Reproducible CCF evidence tests using an isolated local database."""
import copy
import hashlib
import json
import os
import sys
import time
import uuid
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
import main
from carbon_calculator import calculator
from conformity import rule_conformity
from models import Base, User, SupplyChainRecord, CertificateRequest
from signing_helpers import patch_signing_service, register_signing_keys
from signing_protocol import bytes32_hex, bytes32_text


def save(name, value):
    target = os.environ.get("CCF_EVIDENCE_DIR")
    if target:
        folder = Path(target)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / (name + ".json")).write_text(json.dumps(value, ensure_ascii=False, indent=2, default=str), encoding="utf-8")


@pytest.fixture
def bundle(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'evidence.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    request = dict(battery_type="LFP", capacity_kwh="60", valid_years=6,
                   materials={"lithium_carbonate":"30","graphite_anode":"50"},
                   manufacturing={"electricity_kwh":"2200","direct_kg":"0"},
                   transport={"raw_distance_km":"500","raw_weight_t":"0.5"},
                   evidence_reference="CCF-SYNTHETIC-MES-001")
    with Session() as db:
        user = User(username="ccf_test", password_hash="UNUSABLE", role="enterprise", approved=True,
                    enterprise_id="CCF_SYNTHETIC", enterprise_name="Synthetic test enterprise",
                    supply_chain_role="battery_manufacturer")
        db.add(user)
        db.commit()
        register_signing_keys(db)
        patch_signing_service(monkeypatch)
        response = main.enterprise_upload(main.BatteryUploadRequest(**request), user, db)
        db.commit()
        record = db.query(SupplyChainRecord).one()
        cert = db.query(CertificateRequest).one()
        result = dict(request=request, object_id=record.battery_id, private_data=record.private_data,
                      certificate_data=cert.battery_data, status=cert.status, reviewed_at=record.reviewed_at,
                      data_hash=record.data_hash)
        yield result
    engine.dispose()


def test_c01_persisted_fields(bundle):
    data = bundle["private_data"]
    assert data["specification"]["materials"] == bundle["request"]["materials"]
    calc = data["calculation"]
    for key in ("factor_snapshot","factor_catalog_version","methodology_version","methodology_basis",
                "methodology_boundary","evidence_reference","activity_data_complete","C_cradle_to_gate","carbon_per_kWh"):
        assert calc[key]
        assert calc[key] == bundle["certificate_data"][key]
    assert all(row["unit"] and row["version"] and Decimal(row["factor"]) > 0 for row in calc["factor_snapshot"])
    assert bundle["status"] == "pending" and bundle["reviewed_at"]
    save("C01-persisted-fields", bundle)


def test_c02_freeze_sources():
    files = [ROOT/"backend"/name for name in ("carbon_calculator.py","conformity.py","public_factor_catalog.py","main.py","relayer.py")]
    files += [ROOT/"frontend/package-lock.json", Path(__file__)]
    hashes = {str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    assert len(hashes) == 7 and all(len(h) == 64 for h in hashes.values())
    save("C02-source-manifest", hashes)


def test_c03_replay_and_independent_reference(bundle):
    spec = bundle["private_data"]["specification"]
    original = bundle["private_data"]["calculation"]
    factors = {r["material"]:str(r["factor"]) for r in original["factor_snapshot"]}
    runs = [calculator.calculate(copy.deepcopy(spec), dict(factors)) for _ in range(3)]
    assert runs[0] == runs[1] == runs[2]
    grid = factors["china_grid_2024"]
    # Independent arithmetic for this explicit sample, including documented defaults.
    material = Decimal("30") * Decimal("9.0") + Decimal("50") * Decimal("5.2")
    reference = material + Decimal("500") * Decimal("0.5") * Decimal(str(factors["road_transport"]))
    reference += material * Decimal("0.5") + Decimal("2200") * Decimal(str(grid)) * Decimal("1.2")
    reference = reference.quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
    assert runs[0]["C_cradle_to_gate"] == reference == Decimal(original["C_cradle_to_gate"])
    assert runs[0]["carbon_per_kWh"] == (reference / Decimal("60")).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
    save("C03-replay-reference", dict(specification=spec,factors=factors,runs=runs,reference_total=round(reference,2)))


def test_c04_input_factor_and_version_changes(bundle):
    spec=bundle["private_data"]["specification"]
    calc=bundle["private_data"]["calculation"]
    factors={r["material"]:str(r["factor"]) for r in calc["factor_snapshot"]}
    base=calculator.calculate(spec,factors)
    changed=copy.deepcopy(spec)
    changed["manufacturing"]["electricity_kwh"] = str(Decimal(changed["manufacturing"]["electricity_kwh"]) + 100)
    activity=calculator.calculate(changed,factors)
    altered=dict(factors,china_grid_2024=str(Decimal(factors["china_grid_2024"]) + Decimal("0.1")))
    factor=calculator.calculate(spec,altered)
    assert activity["C_cradle_to_gate"] > base["C_cradle_to_gate"]
    assert factor["C_cradle_to_gate"] > base["C_cradle_to_gate"]
    invalid={}
    for key in ("methodology_version","methodology_boundary","methodology_basis"):
        sample=copy.deepcopy(calc); sample[key]="unsupported"
        invalid[key]=rule_conformity(sample)
        assert not invalid[key]["is_conforming"]
    save("C04-change-sensitivity",dict(base=base,activity=activity,factor=factor,invalid_versions=invalid))


def test_c05_missing_required_evidence(bundle):
    calc=bundle["private_data"]["calculation"]
    results={}
    for key in ("evidence_reference","activity_data_complete","factor_snapshot","factor_catalog_version",
                "methodology_version","methodology_basis","methodology_boundary","capacity_kwh","C_cradle_to_gate","carbon_per_kWh"):
        sample=copy.deepcopy(calc); sample.pop(key)
        result=rule_conformity(sample)
        assert not result["is_conforming"] and result["reasons"]
        results[key]=result
    save("C05-missing-fields",results)


def test_perf_calculation_samples(bundle):
    spec=bundle["private_data"]["specification"]
    factors={r["material"]:str(r["factor"]) for r in bundle["private_data"]["calculation"]["factor_snapshot"]}
    for _ in range(20): calculator.calculate(spec,factors)
    samples=[]
    for _ in range(200):
        start=time.perf_counter_ns(); result=calculator.calculate(spec,factors)
        samples.append((time.perf_counter_ns()-start)/1e6)
        assert result["C_cradle_to_gate"] > 0
    save("PERF-calculation",dict(unit="ms",sample_count=200,warmup=20,samples=samples,
                                median=sorted(samples)[100],p95=sorted(samples)[189],maximum=max(samples)))
