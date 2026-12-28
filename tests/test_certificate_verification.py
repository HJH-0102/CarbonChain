from pathlib import Path
import sys

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))

from certificate import generate_certificate_label
from identifiers import create_battery_passport_number, identifier_kind, is_platform_battery_number
from main import _normalize_public_verify_code


def test_backend_normalizes_new_certificate_urls():
    serial = "AbCdEf0123456789GhIj"
    assert _normalize_public_verify_code(f"https://example.test/login.html#/verify/{serial}") == serial
    assert _normalize_public_verify_code(f"https://example.test/?code={serial}") == serial


def test_new_passport_identifiers_are_self_checking_and_unique():
    from datetime import datetime, timezone
    issued_at = datetime(2026, 10, 11, tzinfo=timezone.utc)
    numbers = {create_battery_passport_number("MFG_001", issued_at) for _ in range(1000)}
    assert len(numbers) == 1000
    assert all(is_platform_battery_number(value) for value in numbers)
    assert all(identifier_kind(value) == "carbonchain_passport" for value in numbers)


def test_physical_label_uses_a_9_by_5_reference_canvas(tmp_path):
    from datetime import datetime, timezone
    battery_id = create_battery_passport_number("MFG_001", datetime(2026, 10, 11, tzinfo=timezone.utc))
    label = generate_certificate_label(
        battery_id, battery_id, "LFP", "2026-10-11", "2032-10-09", "测试生产企业",
        f"https://example.test/login.html#/verify/{battery_id}", str(tmp_path),
    )
    import re
    page = Path(label).read_bytes().decode("latin-1", errors="ignore")
    media_box = re.search(r"/MediaBox \[0 0 ([0-9.]+) ([0-9.]+)\]", page)
    assert media_box
    width = float(media_box.group(1)) / 72 * 25.4
    height = float(media_box.group(2)) / 72 * 25.4
    assert abs(width / height - 9 / 5) < 0.01
