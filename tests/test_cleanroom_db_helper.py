import os
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deployment/scripts/run-with-cleanroom-db.py"


def test_cleanroom_helper_injects_host_url_without_printing_password(tmp_path):
    password = "random-cleanroom-password-9f3a"
    env_file = tmp_path / ".env.cleanroom"
    secret = tmp_path / ".runtime" / "secrets" / "postgres_password"
    secret.parent.mkdir(parents=True)
    secret.write_text(password + "\n", encoding="ascii")
    env_file.write_text(
        "POSTGRES_USER=carbonchain\nPOSTGRES_DB=carbonchain_green\n"
        "POSTGRES_HOST_PORT=55439\nPOSTGRES_PASSWORD_FILE=.runtime/secrets/postgres_password\n",
        encoding="utf-8",
    )
    child = tmp_path / "child.py"
    child.write_text(
        "import os\nfrom urllib.parse import urlsplit\n"
        "url = os.environ['CARBONCHAIN_DATABASE_URL']\nparts = urlsplit(url)\n"
        "assert parts.hostname == '127.0.0.1'\nassert parts.port == 55439\n"
        "assert parts.path == '/carbonchain_green'\n"
        "assert parts.password == 'random-cleanroom-password-9f3a'\n"
        "print('child database configuration accepted')\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--env-file", str(env_file), "--", sys.executable, str(child)],
        cwd=ROOT, capture_output=True, text=True,
        env={**os.environ, "CARBONCHAIN_DATABASE_URL": "inherited-value"}, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "child database configuration accepted" in result.stdout
    assert password not in result.stdout
    assert password not in result.stderr


def test_cleanroom_helper_does_not_put_password_in_command_line(tmp_path):
    secret = tmp_path / "password"
    secret.write_text("random-password\n", encoding="ascii")
    env_file = tmp_path / ".env.cleanroom"
    env_file.write_text(
        f"POSTGRES_USER=u\nPOSTGRES_DB=d\nPOSTGRES_HOST_PORT=5432\nPOSTGRES_PASSWORD_FILE={secret}\n",
        encoding="utf-8",
    )
    assert "random-password" not in " ".join(sys.argv)
    assert "random-password" not in subprocess.list2cmdline([sys.executable, str(SCRIPT), "--env-file", str(env_file)])
