from pathlib import Path

import importlib.util

import pytest


ROOT = Path(__file__).parents[1]
BOOTSTRAP = ROOT / "deployment/scripts/bootstrap-initial-regulator.py"
PASSWORD_MODULE = ROOT / "deployment/scripts/initial_password.py"
SPEC = importlib.util.spec_from_file_location("initial_password", PASSWORD_MODULE)
initial_password = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(initial_password)


def test_initial_regulator_uses_defined_super_admin_scope():
    source = BOOTSTRAP.read_text(encoding="utf-8")
    assert '"super_admin"' in source
    assert "regulator_scope='global'" not in source


def test_initial_regulator_bootstrap_contains_only_standard_regulators():
    source = BOOTSTRAP.read_text(encoding="utf-8")
    assert "DEFAULT_REGULATOR_PASSWORD" not in source
    for username in ("admin", "admin1", "admin2"):
        assert f'("{username}",' in source
    assert "seed_data" not in source
    assert "BATTERY_COUNT" not in source


def test_initial_regulator_password_is_prompted_and_confirmed(monkeypatch):
    answers = iter(("a-secure-password", "a-secure-password"))
    monkeypatch.setattr(initial_password.getpass, "getpass", lambda _prompt: next(answers))

    assert initial_password.read_initial_password() == "a-secure-password"


@pytest.mark.parametrize(
    ("answers", "message"),
    [
        (("a-secure-password", "different-password"), "passwords do not match"),
        (("short", "short"), "password must contain at least 12 characters"),
    ],
)
def test_initial_regulator_password_rejects_invalid_values(monkeypatch, answers, message):
    values = iter(answers)
    monkeypatch.setattr(initial_password.getpass, "getpass", lambda _prompt: next(values))

    with pytest.raises(SystemExit, match=message):
        initial_password.read_initial_password()
