"""Rule-conformity checks used by the certificate workflow.

Carbon performance bands are comparative platform indicators. They are not a
substitute for the accounting-rule conformity decision required before a
certificate can be issued.
"""
from __future__ import annotations

from typing import Any


METHODOLOGY_VERSION = "CCF-2026.2"
METHODOLOGY_BASIS = "GB/T 24067-2024"
METHODOLOGY_BOUNDARY = "cradle-to-gate"
STANDARDS_BASIS = (
    "GB/T 24067-2024",
    "ISO 14067:2018",
)


def rule_conformity(data: dict[str, Any] | None) -> dict[str, Any]:
    """Return a deterministic, explainable conformity decision.

    This is intentionally independent of ``green_grade``: no platform carbon
    performance band is a legal or regulatory pass/fail threshold.
    """
    data = data or {}
    reasons: list[str] = []
    if data.get("methodology_version") != METHODOLOGY_VERSION:
        reasons.append("methodology_version_not_applicable")
    if data.get("methodology_basis") != METHODOLOGY_BASIS:
        reasons.append("methodology_basis_missing")
    if data.get("methodology_boundary") != METHODOLOGY_BOUNDARY:
        reasons.append("accounting_boundary_not_applicable")
    if not data.get("factor_catalog_version") or not data.get("factor_snapshot"):
        reasons.append("emission_factor_provenance_missing")
    if not data.get("evidence_reference"):
        reasons.append("evidence_reference_missing")
    if not data.get("activity_data_complete"):
        reasons.append("required_activity_data_missing")
    if float(data.get("capacity_kwh") or 0) <= 0:
        reasons.append("rated_capacity_invalid")
    if float(data.get("C_cradle_to_gate", data.get("C_total", 0)) or 0) <= 0:
        reasons.append("carbon_footprint_invalid")
    if float(data.get("carbon_per_kWh") or 0) <= 0:
        reasons.append("carbon_intensity_invalid")

    return {
        "status": "conforming" if not reasons else "non_conforming",
        "is_conforming": not reasons,
        "reasons": reasons,
        "standards_basis": list(STANDARDS_BASIS),
        "methodology_version": METHODOLOGY_VERSION,
        "methodology_basis": METHODOLOGY_BASIS,
        "boundary": METHODOLOGY_BOUNDARY,
        "performance_band_is_certification_grade": False,
    }


def rejection_comment(conformity: dict[str, Any]) -> str:
    reasons = ", ".join(conformity.get("reasons") or [])
    return f"系统规则校验不通过，默认拒绝签发；缺项：{reasons}"[:500]


def stage_rule_conformity(private_data: dict[str, Any] | None) -> bool:
    """Evaluate a single lifecycle declaration without using its performance band."""
    private_data = private_data or {}
    activity = private_data.get("activity_data")
    return bool(
        float(private_data.get("declared_carbon_kg") or 0) > 0
        and isinstance(activity, dict)
        and activity
        and private_data.get("evidence_reference")
    )
