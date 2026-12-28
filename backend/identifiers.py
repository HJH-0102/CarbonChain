"""Opaque public identifier rules for CarbonChain passport records.

The public code intentionally carries no enterprise, location, date, product
or lifecycle data. Those attributes remain in the signed registry. The code
does not replace manufacturer coding obligations under GB/T 34014-2017.
"""
from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime

_PASSPORT_RE = re.compile(r"^[A-Za-z0-9]{20}$")
_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def _check(prefix: str) -> str:
    digest = hashlib.sha256(prefix.encode("ascii")).digest()
    return "".join(_ALPHABET[value % len(_ALPHABET)] for value in digest[:4])


def _sequence() -> str:
    # 95 random bits keeps collision probability negligible at national-scale
    # volumes; database unique indexes remain the final concurrency guard.
    return "".join(secrets.choice(_ALPHABET) for _ in range(16))


def create_battery_passport_number(enterprise_id: str, issued_at: datetime | None = None) -> str:
    """Generate an opaque 20-character public number when registration begins.

    ``enterprise_id`` and ``issued_at`` are accepted to keep the creation API
    stable, but are deliberately excluded from the public identifier.
    """
    del enterprise_id, issued_at
    prefix = _sequence()
    return f"{prefix}{_check(prefix)}"


def create_factory_number(enterprise_id: str) -> str:
    """Return the stable platform code for the enterprise's registered factory."""
    del enterprise_id
    prefix = f"F{_sequence()}"
    return f"{prefix}{_check(prefix)}"


def create_production_line_number(enterprise_id: str, line_number: int) -> str:
    """Return a stable factory production-line code."""
    del enterprise_id, line_number
    prefix = f"L{_sequence()}"
    return f"{prefix}{_check(prefix)}"


def create_production_batch_number(enterprise_id: str, produced_at: datetime | None = None) -> str:
    """Return the batch registration code bound to a newly created passport."""
    del enterprise_id, produced_at
    prefix = f"P{_sequence()}"
    return f"{prefix}{_check(prefix)}"


def is_platform_battery_number(value: str) -> bool:
    return bool(_PASSPORT_RE.fullmatch(value or "") and _check(value[:-4]) == value[-4:])


def identifier_kind(value: str) -> str:
    """Classify the current opaque passport identifier."""
    if is_platform_battery_number(value):
        return "carbonchain_passport"
    return "invalid"
