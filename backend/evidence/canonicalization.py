from __future__ import annotations

import hashlib
from typing import Any

import rfc8785

from .errors import CanonicalizationError, EvidenceProtocolError
from .normalization import normalize_protocol_value

SCHEME = "cc-evidence-c14n-v1"


def canonical_bytes(value: Any) -> bytes:
    try:
        return rfc8785.dumps(normalize_protocol_value(value))
    except Exception as exc:
        if isinstance(exc, EvidenceProtocolError):
            raise
        raise CanonicalizationError(str(exc)) from exc


def canonical_text(value: Any) -> str:
    return canonical_bytes(value).decode("utf-8")


def digest_bytes(value: Any, domain: bytes = b"") -> bytes:
    return hashlib.sha256(domain + canonical_bytes(value)).digest()


def digest_text(value: Any, domain: bytes = b"") -> str:
    return "sha256:" + digest_bytes(value, domain).hex()


def digest_raw(data: bytes, domain: bytes = b"") -> str:
    return "sha256:" + hashlib.sha256(domain + data).hexdigest()
