from __future__ import annotations

import base64
import re
import unicodedata
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any

from .errors import InvalidDecimal, InvalidDigest, InvalidEvidencePath, InvalidTimestamp, NormalizationError

SUPPORTED_UNITS = frozenset({"kg", "t", "km", "kWh", "t.km", "kgCO2e", "kgCO2e/kWh"})
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_PATH_RE = re.compile(r"^/(?:[^/]*)?(?:/[^/]*)*$")


def normalize_decimal(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise InvalidDecimal("decimal value must be a non-empty string")
    if any(ch in value for ch in " \t\r\n"):
        raise InvalidDecimal("decimal cannot contain whitespace")
    try:
        number = Decimal(value)
    except (InvalidOperation, ValueError) as exc:
        raise InvalidDecimal("invalid decimal") from exc
    if not number.is_finite():
        raise InvalidDecimal("decimal must be finite")
    if value.lower().startswith(("0x", "0b", "0o")):
        raise InvalidDecimal("invalid decimal syntax")
    result = format(number, "f")
    if "." in result:
        result = result.rstrip("0").rstrip(".")
    if result in ("", "-0", "+0"):
        return "0"
    if result.startswith("+"):
        result = result[1:]
    return result


def normalize_integer(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"-?(?:0|[1-9][0-9]*)", value):
        raise NormalizationError("integer must be a decimal string without exponent or leading zero")
    if value == "-0":
        return "0"
    if value.startswith("-"):
        return value
    return str(int(value))


def normalize_timestamp(value: str) -> str:
    if not isinstance(value, str):
        raise InvalidTimestamp("timestamp must be a string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise InvalidTimestamp("invalid timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InvalidTimestamp("timestamp must be timezone-aware")
    if re.search(r"\.\d{4,}(?:Z|[+-]\d{2}:\d{2})$", value):
        raise InvalidTimestamp("timestamp precision finer than milliseconds is forbidden")
    utc = parsed.astimezone(timezone.utc).replace(microsecond=(parsed.microsecond // 1000) * 1000)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


def validate_digest(value: str) -> str:
    if not isinstance(value, str) or not _DIGEST_RE.fullmatch(value):
        raise InvalidDigest("digest must be sha256:<64 lowercase hex>")
    return value


def validate_evidence_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/") or path == "" or not _PATH_RE.fullmatch(path):
        raise InvalidEvidencePath("evidence path must be a non-root RFC 6901 JSON Pointer")
    for token in path.split("/")[1:]:
        i = 0
        while i < len(token):
            if token[i] == "~":
                if i + 1 >= len(token) or token[i + 1] not in "01":
                    raise InvalidEvidencePath("invalid RFC 6901 escape")
                i += 2
            else:
                i += 1
    return unicodedata.normalize("NFC", path)


def validate_unit(value: str) -> str:
    if value not in SUPPORTED_UNITS:
        raise NormalizationError(f"unsupported canonical unit: {value!r}")
    return value


def _normalize(value: Any, *, key: str | None = None) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, int):
        return value
    if isinstance(value, float):
        raise NormalizationError("float protocol input is forbidden")
    if isinstance(value, str):
        value = unicodedata.normalize("NFC", value)
        if key in {"captured_at", "prepared_at", "reviewed_at"}:
            return normalize_timestamp(value)
        if key == "digest" or (key is not None and key.endswith("_digest")) or key in {"root", "pdf_sha256"}:
            return validate_digest(value)
        if key == "path":
            return validate_evidence_path(value)
        if key == "unit":
            return validate_unit(value)
        return value
    if isinstance(value, list):
        return [_normalize(item) for item in value]
    if isinstance(value, dict):
        result = {unicodedata.normalize("NFC", str(k)): _normalize(v, key=str(k)) for k, v in value.items()}
        value_type = result.get("value_type")
        if value_type == "decimal" and "value" in result:
            if set(result) - {"value_type", "value", "unit", "provenance"}:
                raise NormalizationError("unknown decimal item fields")
            result["value"] = normalize_decimal(result.get("value"))
        elif value_type == "integer" and "value" in result:
            result["value"] = normalize_integer(result.get("value"))
        elif value_type == "boolean" and "value" in result:
            if result.get("value") not in ("true", "false"):
                raise NormalizationError("boolean value must be 'true' or 'false'")
        return result
    raise NormalizationError(f"unsupported protocol value type: {type(value).__name__}")


def normalize_protocol_value(value: Any) -> Any:
    return _normalize(value)


def decode_salt(value: str) -> bytes:
    if not isinstance(value, str):
        raise NormalizationError("salt must be base64url text")
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception as exc:
        raise NormalizationError("invalid base64url salt") from exc
    if len(decoded) != 32 or "=" in value:
        raise NormalizationError("salt must encode exactly 32 bytes without padding")
    return decoded
