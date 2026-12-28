"""Run the suite against an isolated disposable CarbonChain database."""
import atexit
import os
from pathlib import Path
import shutil
import tempfile
import sys
import pytest


TEST_ROOT = Path(tempfile.mkdtemp(prefix="carbonchain-pytest-"))
BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND_ROOT))
os.environ["CARBONCHAIN_ENV"] = "development"
os.environ["CARBONCHAIN_DB_PATH"] = str(TEST_ROOT / "carbonchain.db")
os.environ["CARBONCHAIN_CERTIFICATE_DIR"] = str(TEST_ROOT / "certificates")
os.environ["CARBONCHAIN_PUBLIC_BASE_URL"] = "https://testserver"
os.environ["CARBONCHAIN_CHAIN_ENABLED"] = "false"
os.environ["CARBONCHAIN_CHAIN_V4_TARGET_CHAIN_ID"] = "20261012"
os.environ["CARBONCHAIN_CHAIN_V4_TARGET_CONTRACT_ADDRESS"] = "0x0000000000000000000000000000000000000123"
os.environ["CARBONCHAIN_SIGNING_SERVICE_TOKEN"] = "pytest-signing-service-token"


@pytest.fixture(scope="session", autouse=True)
def explicit_product_fixture():
    if os.getenv("CARBONCHAIN_TEST_SKIP_PRODUCT_FIXTURE") == "1":
        return
    from database import Base, SessionLocal, engine
    from tests.support.product_fixture import ensure_product_fixture
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        ensure_product_fixture(db)
    finally:
        db.close()


@atexit.register
def _cleanup_test_root() -> None:
    shutil.rmtree(TEST_ROOT, ignore_errors=True)
