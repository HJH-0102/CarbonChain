import os
import subprocess
import sys


ROOT = os.path.dirname(os.path.dirname(__file__))


def test_production_still_requires_jwt_secret():
    result = subprocess.run(
        [sys.executable, "-c", "import config"],
        cwd=os.path.join(ROOT, "backend"),
        env={**os.environ, "CARBONCHAIN_ENV": "production",
             "CARBONCHAIN_JWT_SECRET": "", "CARBONCHAIN_JWT_SECRET_FILE": ""},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "CARBONCHAIN_JWT_SECRET is required in production" in result.stderr


def test_migration_environment_does_not_require_jwt_secret():
    result = subprocess.run(
        [sys.executable, "-c", "import config; assert config.IS_MIGRATION"],
        cwd=os.path.join(ROOT, "backend"),
        env={**os.environ, "CARBONCHAIN_ENV": "migration",
             "CARBONCHAIN_JWT_SECRET": "", "CARBONCHAIN_JWT_SECRET_FILE": ""},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
