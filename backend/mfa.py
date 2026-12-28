"""TOTP MFA with encrypted secrets and one-time recovery codes."""
import base64
import io
import secrets

import bcrypt
from cryptography.fernet import Fernet, InvalidToken
import pyotp
import qrcode

from config import IS_PRODUCTION, JWT_SECRET, MFA_ENCRYPTION_KEY


def _fernet() -> Fernet:
    key = MFA_ENCRYPTION_KEY
    if not key:
        if IS_PRODUCTION:
            raise RuntimeError("CARBONCHAIN_MFA_ENCRYPTION_KEY is required in production")
        import hashlib
        key = base64.urlsafe_b64encode(hashlib.sha256((JWT_SECRET + ":mfa-dev").encode()).digest()).decode()
    return Fernet(key.encode())


def encrypt_secret(secret: str) -> str:
    return _fernet().encrypt(secret.encode()).decode()


def decrypt_secret(ciphertext: str) -> str:
    try:
        return _fernet().decrypt(ciphertext.encode()).decode()
    except InvalidToken as exc:
        raise RuntimeError("MFA secret cannot be decrypted") from exc


def verify_totp(ciphertext: str, code: str) -> bool:
    normalized = "".join(character for character in code if character.isdigit())
    return len(normalized) == 6 and pyotp.TOTP(decrypt_secret(ciphertext)).verify(normalized, valid_window=1)


def generate_enrollment(username: str) -> dict:
    secret = pyotp.random_base32()
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="CarbonChain")
    image = qrcode.make(uri)
    output = io.BytesIO()
    image.save(output, format="PNG")
    return {
        "secret": secret,
        "encrypted_secret": encrypt_secret(secret),
        "provisioning_uri": uri,
        "qr_data_url": "data:image/png;base64," + base64.b64encode(output.getvalue()).decode(),
    }


def generate_recovery_codes() -> tuple[list[str], list[str]]:
    codes = [secrets.token_hex(5).upper() for _ in range(8)]
    hashes = [bcrypt.hashpw(code.encode(), bcrypt.gensalt()).decode() for code in codes]
    return codes, hashes


def consume_recovery_code(code: str, hashes: list[str]) -> tuple[bool, list[str]]:
    normalized = code.strip().upper()
    for index, stored in enumerate(hashes or []):
        if bcrypt.checkpw(normalized.encode(), stored.encode()):
            return True, hashes[:index] + hashes[index + 1:]
    return False, hashes
