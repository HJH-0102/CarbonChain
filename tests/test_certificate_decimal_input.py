from pathlib import Path

from certificate import generate_certificate


def test_certificate_accepts_persisted_decimal_strings(tmp_path):
    path = generate_certificate(
        battery_id="BAT-DECIMAL", battery_type="LFP",
        total_carbon="2369.34", carbon_per_kwh="39.489",
        green_grade="A+", green_label="Deep Green", capacity_kwh="60",
        certificate_serial="BAT-DECIMAL", verification_code="https://example.test/verify",
        manufacturer_name="Cleanroom Manufacturer", output_dir=str(tmp_path),
    )

    assert Path(path).is_file()
    assert Path(path).stat().st_size > 0
