"""Curated, citable public-data provenance for the competition factor catalog."""
from models import EmissionFactor


PUBLIC_FACTOR_METADATA = {
    "china_grid_2024": {
        "source_title": "生态环境部全国电网平均碳排放因子公开发布资料",
        "source_url": "https://www.mee.gov.cn/",
        "geography": "中国", "reference_year": "2024", "boundary": "发电端平均因子",
        "quality_level": "official-public", "license_note": "公开政务信息，引用时保留发布版本",
        "citation": "生态环境部，全国电网平均碳排放因子公开发布资料。",
    },
    "china_grid_2022": {
        "source_title": "生态环境部全国电网平均碳排放因子公开发布资料",
        "source_url": "https://www.mee.gov.cn/",
        "geography": "中国", "reference_year": "2022", "boundary": "发电端平均因子",
        "quality_level": "official-public", "license_note": "公开政务信息，引用时保留发布版本",
        "citation": "生态环境部，全国电网平均碳排放因子公开发布资料。",
    },
    "road_transport": {
        "source_title": "UK Government GHG Conversion Factors for Company Reporting",
        "source_url": "https://www.gov.uk/government/collections/government-conversion-factors-for-company-reporting",
        "geography": "国际参考", "reference_year": "2024", "boundary": "货运 t·km",
        "quality_level": "official-public", "license_note": "Open Government Licence，使用时核对年度表。",
        "citation": "UK Department for Energy Security and Net Zero, GHG Conversion Factors for Company Reporting.",
    },
    "rail_transport": {
        "source_title": "UK Government GHG Conversion Factors for Company Reporting",
        "source_url": "https://www.gov.uk/government/collections/government-conversion-factors-for-company-reporting",
        "geography": "国际参考", "reference_year": "2024", "boundary": "货运 t·km",
        "quality_level": "official-public", "license_note": "Open Government Licence，使用时核对年度表。",
        "citation": "UK Department for Energy Security and Net Zero, GHG Conversion Factors for Company Reporting.",
    },
    "sea_transport": {
        "source_title": "UK Government GHG Conversion Factors for Company Reporting",
        "source_url": "https://www.gov.uk/government/collections/government-conversion-factors-for-company-reporting",
        "geography": "国际参考", "reference_year": "2024", "boundary": "货运 t·km",
        "quality_level": "official-public", "license_note": "Open Government Licence，使用时核对年度表。",
        "citation": "UK Department for Energy Security and Net Zero, GHG Conversion Factors for Company Reporting.",
    },
    "air_transport": {
        "source_title": "UK Government GHG Conversion Factors for Company Reporting",
        "source_url": "https://www.gov.uk/government/collections/government-conversion-factors-for-company-reporting",
        "geography": "国际参考", "reference_year": "2024", "boundary": "货运 t·km",
        "quality_level": "official-public", "license_note": "Open Government Licence，使用时核对年度表。",
        "citation": "UK Department for Energy Security and Net Zero, GHG Conversion Factors for Company Reporting.",
    },
}


def ensure_public_factor_catalog(db, factor_defaults: dict | None = None) -> None:
    """Backfill provenance and initialise the curated public factors when absent."""
    for material, metadata in PUBLIC_FACTOR_METADATA.items():
        factor = db.query(EmissionFactor).filter_by(material=material).first()
        if not factor:
            source = (factor_defaults or {}).get(material)
            if not source:
                continue
            factor = EmissionFactor(
                material=material, factor=float(source[0]), unit=str(source[1]),
                source=str(source[2]) if len(source) > 2 else metadata["source_title"],
                category="transport" if material.endswith("_transport") else "energy",
            )
            db.add(factor)
            db.flush()
        for name, value in metadata.items():
            setattr(factor, name, value)
        factor.is_public = True
        factor.version = "EF-PUBLIC-2026.1"
