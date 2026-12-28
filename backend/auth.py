"""认证与权限模块 — JWT + 双角色"""
import jwt
import bcrypt
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict
from config import (JWT_SECRET, JWT_ALGORITHM, JWT_EXPIRE_MINUTES,
                    JWT_ISSUER, JWT_AUDIENCE)


def hash_password(password: str) -> str:
    """密码哈希"""
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    """验证密码"""
    return bcrypt.checkpw(password.encode(), hashed.encode())


def create_token(user_id: int, role: str, enterprise_id: str = None, auth_version: int = 1) -> str:
    """生成 JWT Token"""
    payload = {
        "sub": str(user_id),
        "role": role,
        "ent": enterprise_id or "",
        "ver": auth_version,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "jti": secrets.token_urlsafe(16),
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + timedelta(minutes=JWT_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token: str) -> Optional[Dict]:
    """解析 JWT Token"""
    try:
        token = token.replace("Bearer ", "")
        return jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
            audience=JWT_AUDIENCE,
            options={"require": ["sub", "exp", "iat", "iss", "aud", "jti", "ver"]},
        )
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


REGULATOR_SCOPE_PERMISSIONS = {
    "super_admin": {
        "governance:view", "enterprise:audit", "certificate:audit",
        "lifecycle:audit", "blockchain:operate", "regulator:manage", "system:admin",
    },
    "certificate_auditor": {
        "governance:view", "enterprise:audit", "certificate:audit",
    },
    "lifecycle_auditor": {
        "governance:view", "lifecycle:audit", "blockchain:operate",
    },
}


def regulator_permissions(scope: str | None) -> set[str]:
    return set(REGULATOR_SCOPE_PERMISSIONS.get(scope or "", set()))
