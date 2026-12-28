from evidence.adapters import _sha256_digest
from evidence.normalization import normalize_decimal


def test_certificate_projection_decimal_comparison_is_exact_but_scale_insensitive():
    assert normalize_decimal("39.489000") == normalize_decimal("39.489")
    assert normalize_decimal("39.489001") != normalize_decimal("39.489")


def test_certificate_projection_normalizes_public_sha256_values():
    digest = "ab" * 32
    assert _sha256_digest(digest) == "sha256:" + digest
    assert _sha256_digest("sha256:" + digest) == "sha256:" + digest
