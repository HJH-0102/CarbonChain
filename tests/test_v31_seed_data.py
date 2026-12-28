import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys


def test_clean_seed_creates_prepared_certificate_candidates_and_three_accounts_per_role(tmp_path):
    project = Path(__file__).resolve().parents[1]
    database = tmp_path / "seed.db"
    certificates = tmp_path / "certificates"
    env = os.environ.copy()
    env.update({
        "CARBONCHAIN_ENV": "development",
        "CARBONCHAIN_DB_PATH": str(database),
        "CARBONCHAIN_CERTIFICATE_DIR": str(certificates),
        "CARBONCHAIN_PUBLIC_BASE_URL": "https://seed.example.test",
        "PYTHONPATH": str(project / "backend"),
    })
    command = (
        "import json; from seed_data import seed_all; "
        f"print(json.dumps(seed_all(force=True, battery_count=20, certificate_dir=r'{certificates}', "
        "public_base_url='https://seed.example.test'), sort_keys=True))"
    )
    result = subprocess.run(
        [sys.executable, "-c", command],
        cwd=project,
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=120,
    )
    stats = json.loads(result.stdout.strip().splitlines()[-1])
    assert stats["users"] == 21
    assert stats["enterprises"] == 18
    assert stats["batteries"] == 20
    assert stats["certificates"] == 20
    assert stats["signed_certificates"] == 0
    assert stats["prepared_certificates"] == 19
    assert stats["outbox_pending"] == 0
    assert len(list(certificates.glob("*.pdf"))) == 19

    connection = sqlite3.connect(database)
    try:
        roles = dict(connection.execute(
            "SELECT supply_chain_role, count(*) FROM users WHERE role='enterprise' GROUP BY supply_chain_role"
        ))
        certificates_rows = connection.execute(
            "SELECT status, certificate_serial, signature_version FROM certificate_requests"
        ).fetchall()
        assignments = connection.execute("SELECT stage_assignments FROM batteries").fetchall()
    finally:
        connection.close()
    assert set(roles.values()) == {3}
    assert len(roles) == 6
    approved = [row for row in certificates_rows if row[0] == "prepared"]
    rejected = [row for row in certificates_rows if row[0] == "rejected"]
    assert len(approved) == 19 and len(rejected) == 1
    assert all(len(serial) == 20 and serial.isalnum() for _status, serial, _version in approved)
    assert all(version is None for _status, _serial, version in approved)
    assert rejected[0][1:] == (None, None)
    assert all(len(json.loads(value)) == 5 for (value,) in assignments)
