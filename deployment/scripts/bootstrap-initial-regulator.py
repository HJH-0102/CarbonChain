"""Create the three standard regulator accounts for an empty installation."""
import os
import sys
from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from initial_password import read_initial_password

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / 'backend'))

try:
    from backend.auth import hash_password
    from backend.models import Organization, User
except ModuleNotFoundError:
    from auth import hash_password
    from models import Organization, User

DEFAULT_REGULATOR_ACCOUNTS = (
    ("admin", "平台超级管理员", "super_admin", "超级监管操作员"),
    ("admin1", "企业与证书审核员", "certificate_auditor", "证书审核操作员"),
    ("admin2", "生命周期审核员", "lifecycle_auditor", "生命周期审核操作员"),
)


def main():
    database_url = os.getenv('CARBONCHAIN_DATABASE_URL')
    if not database_url:
        raise SystemExit('CARBONCHAIN_DATABASE_URL is required')
    engine = create_engine(database_url)
    Session = sessionmaker(bind=engine)
    with Session() as db:
        existing = {user.username for user in db.query(User).filter(User.role == 'regulator').all()}
    expected = {account[0] for account in DEFAULT_REGULATOR_ACCOUNTS}
    if expected <= existing:
        print('initial regulators ready: already present')
        return
    password = read_initial_password()
    with Session.begin() as db:
        organization = db.query(Organization).filter_by(code='ORG-REGULATOR').one_or_none()
        if organization is None:
            raise SystemExit('ORG-REGULATOR must be bootstrapped before initial regulators')
        existing = {user.username for user in db.query(User).filter(User.role == 'regulator').all()}
        created = []
        for username, operator_name, scope, job_title in DEFAULT_REGULATOR_ACCOUNTS:
            if username in existing:
                continue
            db.add(User(
                username=username,
                operator_id=username,
                operator_name=job_title,
                password_hash=hash_password(password),
                role='regulator',
                approved=True,
                active=True,
                regulator_scope=scope,
                organization_id=organization.id,
                regulator_institution='碳链平台监管中心',
                enterprise_name=operator_name,
                is_demo_account=False,
            ))
            created.append(username)
    print('initial regulators ready: ' + ', '.join(created or ('already present',)))
if __name__ == '__main__': main()
