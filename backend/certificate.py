"""绿色认证报告PDF生成"""
import os
import io
import hashlib
from datetime import datetime
from decimal import Decimal, InvalidOperation
from fpdf import FPDF
from fontTools.ttLib import TTFont
import qrcode

from config import CERTIFICATE_DIR

FONT_DIR = os.path.join(os.path.dirname(__file__), "fonts")
# This curated subset contains all certificate-template and demonstration
# characters. It remains embedded in each PDF for portable Chinese rendering,
# while avoiding repeated parsing of a full CJK font during batch issuance.
FONT_REGULAR = os.path.join(FONT_DIR, "NotoSansSC-Certificate.ttf")
FONT_BOLD = os.path.join(FONT_DIR, "NotoSansSC-Certificate-Bold.ttf")
FULL_FONT_REGULAR = os.path.join(FONT_DIR, "NotoSansSC-Regular.ttf")
FULL_FONT_BOLD = os.path.join(FONT_DIR, "NotoSansSC-Bold.ttf")
_SUBSET_CODEPOINTS: set[int] | None = None

# The platform label is intentionally defined as an aspect-ratio artwork. The
# final physical size is selected by the manufacturer for its carrier and
# printing process; this reference canvas keeps the layout at 9:5.
LABEL_REFERENCE_WIDTH_MM = 90
LABEL_REFERENCE_HEIGHT_MM = 50
LABEL_ASPECT_RATIO = LABEL_REFERENCE_WIDTH_MM / LABEL_REFERENCE_HEIGHT_MM


def _subset_covers(text: str) -> bool:
    """Return whether the fast font contains every character in dynamic text."""
    global _SUBSET_CODEPOINTS
    if _SUBSET_CODEPOINTS is None:
        _SUBSET_CODEPOINTS = set(TTFont(FONT_REGULAR, lazy=True).getBestCmap())
    return all(ord(char) in _SUBSET_CODEPOINTS for char in text)


def _install_certificate_fonts(pdf: FPDF, dynamic_text: str = "") -> None:
    """Embed portable Chinese fonts, falling back for newly registered names."""
    regular, bold = (FONT_REGULAR, FONT_BOLD)
    if dynamic_text and not _subset_covers(dynamic_text):
        regular, bold = FULL_FONT_REGULAR, FULL_FONT_BOLD
    pdf.add_font("NotoSansSC", "", regular)
    pdf.add_font("NotoSansSC", "B", bold)


def _label_value(value: str, limit: int = 14) -> str:
    """Keep variable master-data labels legible inside the label artwork."""
    text = str(value or "未标注").strip()
    return text if len(text) <= limit else f"{text[:limit - 1]}…"


def _rounded_rect(pdf: FPDF, x: float, y: float, w: float, h: float, radius: float, style: str = "D") -> None:
    """Draw a rounded rectangle for physical-label artwork on supported FPDF versions."""
    k, page_height = pdf.k, pdf.h
    r = min(radius, w / 2, h / 2)
    c = r * 0.5522847498
    def point(px: float, py: float) -> str:
        return f"{px * k:.2f} {(page_height - py) * k:.2f}"
    commands = [
        f"{point(x + r, y)} m", f"{point(x + w - r, y)} l",
        f"{point(x + w - r + c, y)} {point(x + w, y + r - c)} {point(x + w, y + r)} c",
        f"{point(x + w, y + h - r)} l",
        f"{point(x + w, y + h - r + c)} {point(x + w - r + c, y + h)} {point(x + w - r, y + h)} c",
        f"{point(x + r, y + h)} l",
        f"{point(x + r - c, y + h)} {point(x, y + h - r + c)} {point(x, y + h - r)} c",
        f"{point(x, y + r)} l",
        f"{point(x, y + r - c)} {point(x + r - c, y)} {point(x + r, y)} c",
        {"F": "f", "DF": "B", "FD": "B"}.get(style, "S"),
    ]
    pdf._out(" ".join(commands))


def _write_physical_label(pdf: FPDF, x: float, y: float, certificate_serial: str,
                          battery_id: str, battery_type: str, issue_date: str,
                          expiry_date: str, manufacturer_name: str,
                          verification_code: str, qr_path: str) -> None:
    """Render the 9:5 physical-label artwork on the reference canvas."""
    pdf.set_fill_color(16, 91, 168)
    _rounded_rect(pdf, x, y, 90, 50, 6, "F")
    pdf.set_fill_color(255, 255, 255)
    _rounded_rect(pdf, x + 1.2, y + 1.2, 87.6, 47.6, 4.8, "F")
    pdf.set_text_color(16, 91, 168)
    pdf.set_font("NotoSansSC", "B", 10.5)
    pdf.set_xy(x + 6, y + 8)
    pdf.cell(52, 5, "CarbonChain 碳链")
    pdf.set_font("NotoSansSC", "", 5.2)
    pdf.set_text_color(75, 93, 117)
    pdf.set_xy(x + 6, y + 14)
    pdf.cell(52, 3, "动力电池碳护照可信标签")
    pdf.set_text_color(25, 43, 70)
    pdf.set_font("NotoSansSC", "B", 5.4)
    pdf.set_xy(x + 6, y + 22)
    pdf.cell(54, 4, f"护照编号：{certificate_serial}")
    pdf.set_font("NotoSansSC", "", 4.8)
    pdf.set_text_color(75, 93, 117)
    pdf.set_xy(x + 6, y + 29)
    pdf.cell(54, 3, f"电池型号：{_label_value(battery_type, 12)}")
    pdf.set_xy(x + 6, y + 34)
    pdf.cell(54, 3, f"生产企业：{_label_value(manufacturer_name, 12)}")
    pdf.image(qr_path, x=x + 63, y=y + 7, w=21, h=21)
    pdf.set_font("NotoSansSC", "B", 4.5)
    pdf.set_text_color(16, 91, 168)
    pdf.set_xy(x + 61, y + 31)
    pdf.cell(25, 3, "扫码核验", align="C")
    pdf.set_font("NotoSansSC", "", 4.2)
    pdf.set_text_color(75, 93, 117)
    pdf.set_xy(x + 6, y + 40)
    pdf.cell(52, 2.5, "证书与护照使用同一唯一编号")
    pdf.set_xy(x + 6, y + 44)
    pdf.cell(52, 2.5, f"签发：{issue_date or '未标注'} ｜ 失效：{expiry_date or '未标注'}")
    pdf.set_xy(x + 60, y + 42)
    pdf.cell(25, 2.5, "以平台台账为准", align="C")


class CompactCertificatePDF(FPDF):
    """Landscape certificate designed for print and phone-camera verification."""

    def __init__(self):
        super().__init__("L", "mm", "A4")
        self.set_auto_page_break(False)

    def generate(self, battery_id: str, battery_type: str, total_carbon: float,
                 carbon_per_kwh: float, green_grade: str, green_label: str,
                 verify_hash: str, capacity_kwh: float = 0, valid_years: int = 6,
                 issue_date=None, expiry_date=None, certificate_serial: str = "",
                 verification_code: str = "", manufacturer_name: str = "",
                 output_path: str = "certificate.pdf") -> str:
        issue_str = issue_date.strftime("%Y-%m-%d") if hasattr(issue_date, "strftime") else str(issue_date or "")[:10]
        expiry_str = expiry_date.strftime("%Y-%m-%d") if hasattr(expiry_date, "strftime") else str(expiry_date or "")[:10]
        digest = verify_hash.removeprefix("0x")
        qr = qrcode.make(
            verification_code or certificate_serial,
            box_size=9, border=3, error_correction=qrcode.constants.ERROR_CORRECT_H,
        )
        qr_path = output_path.replace(".pdf", "_qr.png")
        qr.save(qr_path, format="PNG")

        self.add_page()
        navy = (17, 58, 105)
        blue = (21, 96, 189)
        pale = (236, 244, 253)
        muted = (82, 101, 125)
        grade_color = {"A+": (22, 136, 74), "A": (21, 145, 190), "B": (205, 142, 24), "C": (214, 102, 36), "D": (190, 54, 55)}.get(green_grade, blue)

        self.set_draw_color(*blue)
        self.set_line_width(1.6)
        self.rect(8, 8, 281, 194)
        self.set_draw_color(181, 207, 237)
        self.set_line_width(.35)
        self.rect(11, 11, 275, 188)
        _install_certificate_fonts(self, f"{battery_id}{certificate_serial}{battery_type}{manufacturer_name}")
        self.set_fill_color(*navy)
        self.rect(12, 12, 273, 31, style="F")

        self.set_xy(22, 18)
        self.set_font("NotoSansSC", "B", 17)
        self.set_text_color(255, 255, 255)
        self.cell(0, 8, "CarbonChain 碳链", new_x="LMARGIN", new_y="NEXT")
        self.set_x(22)
        self.set_font("NotoSansSC", "B", 9.5)
        self.cell(0, 5, "动力电池产品碳足迹证书", new_x="LMARGIN", new_y="NEXT")
        self.set_xy(188, 20)
        self.set_font("NotoSansSC", "", 7.5)
        self.cell(82, 5, "可信登记与全生命周期追溯凭证", align="R")
        self.set_xy(188, 27)
        self.set_font("NotoSansSC", "B", 7.2)
        self.cell(82, 5, f"护照/证书编号：{certificate_serial}", align="R")

        self.set_fill_color(*pale)
        _rounded_rect(self, 20, 52, 176, 112, 2, "F")
        self.set_xy(29, 60)
        self.set_font("NotoSansSC", "B", 9)
        self.set_text_color(*muted)
        self.cell(74, 6, "产品碳足迹强度")
        self.set_xy(29, 68)
        self.set_font("Helvetica", "B", 29)
        self.set_text_color(*grade_color)
        self.cell(78, 13, f"{carbon_per_kwh:.1f}")
        self.set_xy(105, 75)
        self.set_font("NotoSansSC", "", 9)
        self.set_text_color(*muted)
        self.cell(54, 6, "gCO2e/kWh")
        self.set_fill_color(*grade_color)
        _rounded_rect(self, 160, 62, 25, 25, 12, "F")
        self.set_xy(160, 68)
        self.set_font("Helvetica", "B", 16)
        self.set_text_color(255, 255, 255)
        self.cell(25, 8, green_grade, align="C")
        self.set_xy(29, 88)
        self.set_font("NotoSansSC", "B", 8)
        self.set_text_color(*navy)
        self.cell(155, 6, "碳强度分级结果，适用范围以平台核算方法与审核结论为准")

        rows = [
            ("电池护照编号", battery_id), ("电池类型", battery_type),
            ("额定容量", f"{capacity_kwh:.1f} kWh"), ("全生命周期碳足迹", f"{total_carbon:.1f} kgCO2e"),
            ("签发日期", issue_str), ("有效期至", expiry_str),
        ]
        y = 103
        for index, (label, value) in enumerate(rows):
            column = index % 2
            row = index // 2
            x = 29 + column * 83
            y = 103 + row * 16
            self.set_xy(x, y)
            self.set_font("NotoSansSC", "", 7)
            self.set_text_color(*muted)
            self.cell(68, 4, label.upper())
            self.set_xy(x, y + 5)
            self.set_font("NotoSansSC", "B", 8.5)
            self.set_text_color(31, 48, 72)
            self.cell(70, 5, value)

        self.set_xy(20, 171)
        self.set_font("NotoSansSC", "B", 7.5)
        self.set_text_color(*navy)
        self.cell(176, 5, "可信登记摘要")
        self.set_xy(20, 177)
        self.set_font("Courier", "", 7)
        self.set_text_color(*muted)
        self.cell(176, 4, digest[:32])
        self.set_xy(20, 182)
        self.cell(176, 4, digest[32:])

        self.set_draw_color(181, 207, 237)
        self.line(198, 52, 198, 187)
        self.set_xy(198, 57)
        self.set_font("NotoSansSC", "B", 8)
        self.set_text_color(*navy)
        self.cell(90, 5, "电池碳护照实物标签", align="C")
        self.set_xy(198, 64)
        self.set_font("NotoSansSC", "", 6.5)
        self.set_text_color(*muted)
        self.cell(90, 4, "动力电池碳护照可信标签", align="C")
        _write_physical_label(
            self, 198, 72, certificate_serial, battery_id, battery_type,
            issue_str, expiry_str, manufacturer_name, verification_code, qr_path,
        )
        self.set_xy(201, 127)
        self.set_font("NotoSansSC", "", 6.5)
        self.set_text_color(*muted)
        self.multi_cell(84, 3.5, "请沿标签边框裁切后粘贴。二维码携带核验网址及护照唯一编号，平台将核验登记签名、文件摘要与链上锚定状态。", align="C")
        self.set_xy(201, 154)
        self.set_font("NotoSansSC", "B", 7.5)
        self.set_text_color(*navy)
        self.cell(84, 5, "编码与追溯依据", align="C")
        self.set_xy(201, 161)
        self.set_font("NotoSansSC", "", 6.4)
        self.set_text_color(*muted)
        self.multi_cell(84, 3.5, "编码参考：GB/T 34014-2017\n溯源参考：GB/T 38698-2020\n标签为平台可信登记标识。", align="C")
        self.set_xy(20, 193)
        self.set_font("NotoSansSC", "", 6.2)
        self.set_text_color(120, 132, 148)
        self.cell(260, 3, "本证书记录平台碳足迹核算与可信登记结果，不替代法定产品合格、安全或强制性认证。", align="C")
        self.output(output_path)
        return output_path


class GreenCertificatePDF(FPDF):

    def __init__(self):
        super().__init__("P", "mm", "A4")
        self.set_auto_page_break(False)

    def generate(self, battery_id: str, battery_type: str, total_carbon: float,
                 carbon_per_kwh: float, green_grade: str, green_label: str,
                 verify_hash: str, capacity_kwh: float = 0,
                 valid_years: int = 10, issue_date=None, expiry_date=None,
                 certificate_serial: str = "", verification_code: str = "",
                 output_path: str = "certificate.pdf") -> str:

        ci_display = f"{carbon_per_kwh:.1f}" if carbon_per_kwh <= 9999 else f"{carbon_per_kwh:.0f}"
        tc_display = f"{total_carbon:.1f}"
        cap_display = f"{capacity_kwh:.0f} kWh" if capacity_kwh >= 0.1 else "N/A"
        if issue_date:
            issue_str = issue_date.strftime("%Y-%m-%d") if hasattr(issue_date, 'strftime') else str(issue_date)[:10]
        else:
            issue_str = datetime.now().strftime("%Y-%m-%d")
        if expiry_date:
            expiry_str = expiry_date.strftime("%Y-%m-%d") if hasattr(expiry_date, 'strftime') else str(expiry_date)[:10]
        else:
            from datetime import timedelta
            expiry_str = (datetime.now() + timedelta(days=valid_years*365)).strftime("%Y-%m-%d")

        safe_map = {"深绿标杆":"Deep Green","绿色领先":"Green Leader","低碳表现":"Low Carbon Performance",
                    "需改进":"Needs Improvement","高碳排放":"High Carbon","未填写":"N/A"}
        green_label = safe_map.get(green_label, green_label)
        green_label = ''.join(c for c in green_label if ord(c) < 128)

        self.add_page()

        qr_data = verification_code or f"CarbonChain|{battery_id}|{green_grade}|{total_carbon}|{verify_hash}"
        qr_img = qrcode.make(qr_data, box_size=8, border=3,
                             error_correction=qrcode.constants.ERROR_CORRECT_H)
        qr_buf = io.BytesIO()
        qr_img.save(qr_buf, format="PNG")
        qr_path = output_path.replace(".pdf", "_qr.png")
        with open(qr_path, "wb") as f:
            f.write(qr_buf.getvalue())

        self.set_draw_color(16, 91, 168)
        self.set_line_width(2)
        self.rect(10, 10, 190, 277)

        self.set_line_width(0.5)
        self.set_draw_color(181, 207, 237)
        self.rect(13, 13, 184, 271)

        self.set_y(35)
        self.set_font("Helvetica", "B", 25)
        self.set_text_color(16, 91, 168)
        self.cell(0, 11, "CARBONCHAIN", align="C", new_x="LMARGIN", new_y="NEXT")
        self.set_font("Helvetica", "B", 16)
        self.set_text_color(26, 52, 86)
        self.cell(0, 8, "BATTERY CARBON FOOTPRINT CERTIFICATE", align="C", new_x="LMARGIN", new_y="NEXT")
        self.set_font("Helvetica", "", 9)
        self.set_text_color(100, 116, 139)
        self.cell(0, 6, "Issued through the CarbonChain trusted data platform", align="C", new_x="LMARGIN", new_y="NEXT")
        self.set_y(self.get_y() + 4)

        self.set_draw_color(16, 91, 168)
        self.set_line_width(1)
        x0 = 30
        self.line(x0, self.get_y(), 210 - x0, self.get_y())
        self.set_y(self.get_y() + 6)

        self.set_text_color(100, 116, 139)
        self.set_font("Helvetica", "", 9)
        display_serial = certificate_serial or f"CERT-{battery_id}-{datetime.now().strftime('%Y%m%d')}"
        self.cell(0, 5, f"Certificate Registration No.: {display_serial}",
                  align="C", new_x="LMARGIN", new_y="NEXT")
        self.cell(0, 5, f"Issue Date: {issue_str}  |  Expiry Date: {expiry_str}  |  Validity: {valid_years} years",
                  align="C", new_x="LMARGIN", new_y="NEXT")
        self.set_y(self.get_y() + 8)

        grade_colors = {"A+": (34, 197, 94), "A": (6, 182, 212), "B": (234, 179, 8),
                        "C": (249, 115, 22), "D": (239, 68, 68)}
        gc = grade_colors.get(green_grade, (100, 100, 100))

        x_center = 105
        self.set_fill_color(*gc)
        self.set_line_width(0)
        self.circle(x_center - 20, self.get_y() + 14, 14, style="F")
        self.set_xy(x_center - 34, self.get_y() + 9)
        self.set_font("Helvetica", "B", 20)
        self.set_text_color(255, 255, 255)
        self.cell(28, 10, green_grade, align="C")

        self.set_xy(40, self.get_y() + 24)
        self.set_font("Helvetica", "B", 36)
        self.set_text_color(*gc)
        self.cell(0, 14, ci_display, align="C", new_x="LMARGIN", new_y="NEXT")
        self.set_y(self.get_y() + 2)
        self.set_font("Helvetica", "", 11)
        self.set_text_color(100, 116, 139)
        self.cell(0, 6, "g CO2 / kWh", align="C", new_x="LMARGIN", new_y="NEXT")

        self.set_y(self.get_y() + 4)
        self.set_font("Helvetica", "B", 16)
        self.set_text_color(*gc)
        self.cell(0, 8, f"{green_grade}  {green_label}", align="C", new_x="LMARGIN", new_y="NEXT")
        self.set_y(self.get_y() + 6)

        x_left = 35
        col1 = 55
        col2 = 80
        short_hash = verify_hash[:10] + "..." + verify_hash[-8:]

        rows = [
            ("Battery ID", battery_id),
            ("Battery Type", battery_type),
            ("Rated Capacity", cap_display),
            ("Total Carbon", f"{tc_display} kg CO2"),
            ("Carbon Intensity", f"{ci_display} g/kWh"),
            ("Carbon Intensity Band", f"{green_grade} ({green_label})"),
            ("Registration Digest", short_hash),
        ]

        for label, value in rows:
            self.set_x(x_left)
            self.set_font("Helvetica", "B", 10)
            self.set_text_color(30, 41, 59)
            self.cell(col1, 7, label)
            self.set_font("Helvetica", "", 10)
            self.set_text_color(71, 85, 105)
            self.cell(col2, 7, str(value), new_x="LMARGIN", new_y="NEXT")

        self.set_y(self.get_y() + 4)

        qr_y = self.get_y()
        qr_size = 42
        self.image(qr_path, x=155, y=qr_y, w=qr_size, h=qr_size)
        self.set_xy(155, qr_y + qr_size + 1)
        self.set_font("Helvetica", "", 6)
        self.set_text_color(120, 120, 120)
        self.cell(qr_size, 3, "SCAN TO VERIFY", align="C", new_x="LMARGIN", new_y="NEXT")

        self.set_xy(x_left, qr_y + 4)
        self.set_font("Helvetica", "B", 8)
        self.set_text_color(30, 41, 59)
        self.cell(0, 5, "Trusted Registration Digest:", new_x="LMARGIN", new_y="NEXT")
        self.set_x(x_left)
        self.set_font("Courier", "", 6.5)
        self.set_text_color(71, 85, 105)
        h = verify_hash
        mid = len(h) // 2
        self.cell(120, 4, h[:mid], new_x="LMARGIN", new_y="NEXT")
        self.set_x(x_left)
        self.cell(120, 4, h[mid:], new_x="LMARGIN", new_y="NEXT")

        self.set_y(max(self.get_y(), qr_y + qr_size + 8))
        self.set_draw_color(200, 200, 200)
        self.set_line_width(0.3)
        self.line(x0, self.get_y(), 210 - x0, self.get_y())

        self.set_y(self.get_y() + 4)
        self.set_font("Helvetica", "", 7)
        self.set_text_color(150, 150, 150)
        self.cell(0, 4, "Verification checks the registration, regulator signature, PDF digest and ledger anchor.", align="C", new_x="LMARGIN", new_y="NEXT")
        self.cell(0, 4, "This certificate does not replace statutory product compliance or safety certification.", align="C", new_x="LMARGIN", new_y="NEXT")
        self.cell(0, 4, "Scan the QR code or enter the registration number at CarbonChain verification service.",
                  align="C", new_x="LMARGIN", new_y="NEXT")

        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        self.output(output_path)
        return output_path


def generate_certificate(battery_id: str, battery_type: str, total_carbon: float,
                         carbon_per_kwh: float, green_grade: str, green_label: str,
                         capacity_kwh: float = 0, valid_years: int = 10,
                         issue_date=None, expiry_date=None,
                         certificate_serial: str = "", verification_code: str = "",
                         manufacturer_name: str = "", output_dir: str = None) -> str:
    if output_dir is None:
        output_dir = CERTIFICATE_DIR
    os.makedirs(output_dir, exist_ok=True)

    try:
        total_carbon = Decimal(str(total_carbon))
        carbon_per_kwh = Decimal(str(carbon_per_kwh))
        capacity_kwh = Decimal(str(capacity_kwh))
    except (InvalidOperation, ValueError) as exc:
        raise ValueError("certificate carbon values must be finite decimals") from exc
    if not all(value.is_finite() for value in (total_carbon, carbon_per_kwh, capacity_kwh)):
        raise ValueError("certificate carbon values must be finite decimals")

    verify_hash = "0x" + hashlib.sha256(
        f"{certificate_serial}|{battery_id}|{total_carbon:.4f}|{carbon_per_kwh:.4f}|{green_grade}".encode()
    ).hexdigest()

    filename = f"cert_{certificate_serial or battery_id}.pdf".replace("/", "_")
    output_path = os.path.join(output_dir, filename)

    cert = CompactCertificatePDF()
    cert.generate(
        battery_id=battery_id, battery_type=battery_type,
        total_carbon=total_carbon, carbon_per_kwh=carbon_per_kwh,
        green_grade=green_grade, green_label=green_label,
        verify_hash=verify_hash, capacity_kwh=capacity_kwh,
        valid_years=valid_years, issue_date=issue_date, expiry_date=expiry_date,
        certificate_serial=certificate_serial, verification_code=verification_code,
        manufacturer_name=manufacturer_name,
        output_path=output_path
    )
    return output_path


def generate_certificate_label(certificate_serial: str, battery_id: str, battery_type: str,
                               issue_date, expiry_date, manufacturer_name: str,
                               verification_code: str,
                               output_dir: str | None = None) -> str:
    """Generate a print-ready 9:5 passport-label reference artwork.

    The PDF uses a 90 x 50 mm reference canvas only to preserve the layout.
    It is not a mandated finished-label size and may be proportionally scaled
    after a carrier and printing process have been selected.
    """
    output_dir = output_dir or CERTIFICATE_DIR
    os.makedirs(output_dir, exist_ok=True)
    safe_serial = certificate_serial.replace("/", "_")
    output_path = os.path.join(output_dir, f"label_{safe_serial}.pdf")
    qr_path = output_path.replace(".pdf", "_qr.png")
    qrcode.make(verification_code, box_size=10, border=2,
                error_correction=qrcode.constants.ERROR_CORRECT_H).save(qr_path, format="PNG")

    # A custom reference format is already width x height. Portrait orientation
    # preserves its 9:5 order; FPDF's landscape mode would swap it again.
    pdf = FPDF("P", "mm", (LABEL_REFERENCE_WIDTH_MM, LABEL_REFERENCE_HEIGHT_MM))
    pdf.set_auto_page_break(False)
    _install_certificate_fonts(pdf, f"{battery_id}{certificate_serial}{battery_type}{manufacturer_name}")
    pdf.add_page()
    issue_str = issue_date.strftime("%Y-%m-%d") if hasattr(issue_date, "strftime") else str(issue_date or "")[:10]
    expiry_str = expiry_date.strftime("%Y-%m-%d") if hasattr(expiry_date, "strftime") else str(expiry_date or "")[:10]
    _write_physical_label(
        pdf, 0, 0, certificate_serial, battery_id, battery_type,
        issue_str, expiry_str, manufacturer_name, verification_code, qr_path,
    )
    pdf.output(output_path)
    return output_path
