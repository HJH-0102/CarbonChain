"""Versioned administrative-region catalogue used by registration and map aggregation.

The catalogue is intentionally code-first.  Display names are presentation data and
must never be used as the identity of a region.  The initial release covers every
province/city/district currently used by the seeded demonstration records; the
catalogue can be replaced by a full Ministry of Civil Affairs export without changing
the API contract.
"""

REGION_DATA_VERSION = "CN-2026.1"

REGIONS = {
    "320000": {"name": "江苏省", "cities": {
        "320400": {"name": "常州市", "districts": {"320411": "新北区", "320412": "武进区"}},
        "320100": {"name": "南京市", "districts": {"320115": "江宁区", "320111": "浦口区"}},
    }},
    "340000": {"name": "安徽省", "cities": {
        "340100": {"name": "合肥市", "districts": {"340111": "包河区", "340104": "蜀山区"}},
    }},
    "510000": {"name": "四川省", "cities": {
        "511500": {"name": "宜宾市", "districts": {"511502": "翠屏区", "511504": "叙州区"}},
    }},
    "360000": {"name": "江西省", "cities": {
        "360700": {"name": "赣州市", "districts": {"360702": "章贡区", "360703": "南康区"}},
    }},
    "430000": {"name": "湖南省", "cities": {
        "430100": {"name": "长沙市", "districts": {"430104": "岳麓区", "430111": "雨花区"}},
    }},
    "440000": {"name": "广东省", "cities": {
        "441300": {"name": "惠州市", "districts": {"441302": "惠城区", "441303": "仲恺区"}},
        "440100": {"name": "广州市", "districts": {"440115": "南沙区", "440112": "黄埔区"}},
        "440200": {"name": "韶关市", "districts": {"440205": "曲江区", "440203": "武江区"}},
    }},
    "310000": {"name": "上海市", "cities": {
        "310000": {"name": "上海市", "districts": {"310115": "浦东新区", "310114": "嘉定区"}},
    }},
    "330000": {"name": "浙江省", "cities": {
        "330200": {"name": "宁波市", "districts": {"330206": "北仑区", "330212": "鄞州区"}},
        "330800": {"name": "衢州市", "districts": {"330803": "衢江区", "330802": "柯城区"}},
    }},
    "110000": {"name": "北京市", "cities": {
        "110000": {"name": "北京市", "districts": {"110105": "朝阳区", "110108": "海淀区"}},
    }},
    "420000": {"name": "湖北省", "cities": {
        "420100": {"name": "武汉市", "districts": {"420102": "江岸区", "420112": "东西湖区"}},
    }},
    "500000": {"name": "重庆市", "cities": {
        "500000": {"name": "重庆市", "districts": {"500112": "渝北区", "500116": "江津区"}},
    }},
    "370000": {"name": "山东省", "cities": {
        "370200": {"name": "青岛市", "districts": {"370214": "城阳区", "370212": "崂山区"}},
    }},
    "350000": {"name": "福建省", "cities": {
        "350200": {"name": "厦门市", "districts": {"350212": "同安区", "350205": "海沧区"}},
    }},
    "410000": {"name": "河南省", "cities": {
        "410300": {"name": "洛阳市", "districts": {"410304": "瀍河回族区", "410305": "涧西区"}},
    }},
}


def region_options(parent_code: str = "") -> list[dict]:
    if not parent_code:
        return [{"code": code, "name": item["name"], "level": "province"} for code, item in REGIONS.items()]
    if parent_code in REGIONS:
        return [{"code": code, "name": item["name"], "level": "city"}
                for code, item in REGIONS[parent_code]["cities"].items()]
    for province in REGIONS.values():
        city = province["cities"].get(parent_code)
        if city:
            return [{"code": code, "name": name, "level": "district"}
                    for code, name in city["districts"].items()]
    return []


def resolve_region(province_code: str, city_code: str, district_code: str) -> dict | None:
    province = REGIONS.get(province_code)
    if not province:
        return None
    city = province["cities"].get(city_code)
    if not city or district_code not in city["districts"]:
        return None
    return {
        "province_code": province_code,
        "province": province["name"],
        "city_code": city_code,
        "city": city["name"],
        "district_code": district_code,
        "district": city["districts"][district_code],
    }


def resolve_region_names(province: str, city: str, district: str) -> dict | None:
    for province_code, province_item in REGIONS.items():
        if province_item["name"] != province:
            continue
        for city_code, city_item in province_item["cities"].items():
            if city_item["name"] != city:
                continue
            for district_code, district_name in city_item["districts"].items():
                if district_name == district:
                    return resolve_region(province_code, city_code, district_code)
    return None
