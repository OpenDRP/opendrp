"""Executive Risk Brief v1: fixed, bounded presentation of a report snapshot."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from io import BytesIO
import os
import re
import unicodedata

from fpdf import FPDF, FontFace
from fpdf.enums import XPos, YPos
from fpdf.fonts import TTFFont
from PIL import Image

from app.schemas.report import EXECUTIVE_SECTIONS
from app.services.breach_severity import severity_label
from app.services.report_logo import normalize_logo
from app.services.report_service import (
    HIBP_NAME, HIBP_URL, MAX_REPORT_BYTES, _find_unicode_pdf_font, embed_report_font_notice,
    enforce_output_bound, ensure_renderable, hibp_findings_in,
    register_report_fonts, report_font_style,
)

SECTION_LABELS = {
    "assets": "Inventory", "phishing": "Phishing findings", "breaches": "Breach findings",
    "exposure": "Exposure observations", "dns": "DNS Security",
}
INK = (17, 24, 39)
MUTED = (71, 85, 105)
LINK = (3, 91, 140)


@dataclass(frozen=True)
class ExecutivePresentation:
    sections: tuple[str, ...]
    version: int
    display_name: str
    accent_color: str
    logo_png: bytes | None = None

    def __post_init__(self):
        if tuple(section for section in EXECUTIVE_SECTIONS if section in self.sections) != self.sections:
            raise ValueError("invalid_report_sections")
        if (
            self.version < 1 or not 1 <= len(self.display_name) <= 120
            or not re.fullmatch(r"#[0-9A-Fa-f]{6}", self.accent_color)
            or any(unicodedata.category(ch).startswith("C") or ch in "<>" for ch in self.display_name)
        ):
            raise ValueError("invalid_branding_snapshot")


def priority_actions(data: dict) -> list[tuple[str, str]]:
    """Priority uses full snapshot counts independently of selected details.

    Fixed precedence: critical open breaches, open phishing, other open
    breaches, coverage. Show at most three; coverage also has its own section.
    """
    summary = data["executive_summary"]
    critical = summary["critical_open_breaches"]
    other = summary["open_breaches"] - critical
    phishing = summary["open_phishing"]
    actions = []
    if critical:
        actions.append((
            "Critical exposure review",
            f"{critical} critical open breach finding(s). Validate the source and apply the incident-response policy if confirmed.",
        ))
    if phishing:
        actions.append((
            "Phishing review",
            f"{phishing} open phishing finding(s) across all dates. Assign a reviewer to confirm relevance and response.",
        ))
    if other:
        actions.append((
            "Other account exposure review",
            f"{other} other open breach finding(s). Review severity, scope and appropriate response.",
        ))
    actions.append((
        "Coverage check",
        "Verify enabled sources, scan schedules and asset scope before drawing conclusions.",
    ))
    return actions[:3]


def _plain(value) -> str:
    if value is None or value == "":
        return "-"
    text = str(getattr(value, "value", value))
    # Stored values are plain text: prevent formatting control characters
    # from introducing headings or distorting rows.
    return "".join(" " if unicodedata.category(ch).startswith("C") else ch for ch in text)


class ExecutivePDF(FPDF):
    def __init__(self, accent: tuple[int, int, int]):
        super().__init__()
        self.accent = accent
        self.set_margins(14, 15, 14)
        self.set_auto_page_break(auto=True, margin=19)
        self.alias_nb_pages()
        unicode_font = _find_unicode_pdf_font()
        self.brand_font = register_report_fonts(self, unicode_font)
        embed_report_font_notice(self, unicode_font)
        self.set_title("Executive Risk Brief")
        self.set_author("OpenDRP")

    def set_font(self, family=None, style="", size=0):
        if family == getattr(self, "brand_font", None):
            style = report_font_style(self, family, style)
        return super().set_font(family, style, size)

    def font(self, size: float, style: str = "", color=INK):
        self.set_font(self.brand_font, style, size)
        self.set_text_color(*color)

    def checked(self, text: str) -> str:
        # Refuse unsupported glyphs instead of silently losing evidence.
        if self.brand_font == "DejaVu":
            for font in self.fonts.values():
                if isinstance(font, TTFFont) and any(ord(ch) not in font.cmap for ch in text if ch not in "\r\n\t"):
                    raise ValueError("pdf_unsupported_text")
        else:
            try:
                text.encode("latin-1")
            except UnicodeEncodeError:
                raise ValueError("pdf_unsupported_text") from None
        return text

    def header(self):
        self.set_y(7)
        self.font(9, "B")
        self.cell(0, 5, "OpenDRP  |  Executive Risk Brief v1", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_draw_color(*self.accent)
        self.set_line_width(1.2)
        self.line(self.l_margin, 14, self.w - self.r_margin, 14)
        self.set_y(19)

    def footer(self):
        self.set_y(-12)
        self.font(8, color=MUTED)
        self.cell(0, 5, f"CONFIDENTIAL  |  OpenDRP  |  Page {self.page_no()}/{{nb}}", align="C")

    def paragraph(self, text: str, *, size: float = 10, style: str = "", color=INK, width: float = 0, link=""):
        self.font(size, style, color)
        self.set_x(self.l_margin)
        self.multi_cell(width or self.epw, max(4.5, size * .45), self.checked(text),
                        align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT, link=link)

    def heading(self, text: str):
        self.ln(3)
        self.paragraph(text, size=14, style="B")

    def credit(self):
        self.paragraph(f"Metrics include data from {HIBP_NAME}.", size=9, style="U", color=LINK, link=HIBP_URL)

    def data_table(self, headings, widths, rows):
        self.font(9)
        self.set_fill_color(255)
        self.set_draw_color(203, 213, 225)
        self.set_line_width(0.2)
        with self.table(
            width=self.epw, col_widths=widths, line_height=4.8, padding=1, text_align="L",
            headings_style=FontFace(emphasis="B", color=255, fill_color=INK),
            cell_fill_color=(245, 247, 250), cell_fill_mode="ROWS",
        ) as table:
            table.row(headings)
            for values, hibp_credit in rows:
                row = table.row(tuple(self.checked(_plain(value)) for value in values))
                if hibp_credit:
                    row.cell(HIBP_NAME, style=FontFace(color=LINK, emphasis="U"), link=HIBP_URL)


def _cover(pdf: ExecutivePDF, data: dict, presentation: ExecutivePresentation, hibp: bool):
    logo_top = pdf.get_y()
    if presentation.logo_png is not None:
        # Validate persisted bytes again, including after database restoration.
        # fpdf2 receives an explicitly decoded in-memory RGB/RGBA PNG image.
        clean = normalize_logo(presentation.logo_png)
        with Image.open(BytesIO(clean), formats=("PNG",)) as image:
            image.load()
            pdf.set_draw_color(203, 213, 225)
            pdf.rect(pdf.w - pdf.r_margin - 35, logo_top, 35, 23)
            pdf.image(image, x=pdf.w - pdf.r_margin - 34, y=logo_top + 1,
                      w=33, h=21, keep_aspect_ratio=True)
    pdf.paragraph(presentation.display_name, size=21, style="B",
                  width=pdf.epw - 40 if presentation.logo_png is not None else pdf.epw)
    if presentation.logo_png is not None:
        pdf.set_y(max(pdf.get_y(), logo_top + 24))
    pdf.paragraph("Executive Risk Brief", size=17, style="B")
    snapshot = datetime.fromisoformat(data["snapshot_at"]).astimezone(timezone.utc)
    start = snapshot - timedelta(days=data["kpi"]["breach_kpi"]["window_days"])
    pdf.paragraph(f"Snapshot {snapshot:%d %b %Y, %H:%M} UTC  |  Template v1  |  Branding v{presentation.version}",
                  size=9, color=MUTED)
    pdf.paragraph(f"7-day window: {start:%d %b %Y, %H:%M} to {snapshot:%d %b %Y, %H:%M} UTC",
                  size=9, color=MUTED)
    kpi = data["kpi"]
    labels = (
        ("Active assets", kpi["total_assets"]),
        ("Phishing records (all)", kpi["total_phishing"]),
        ("Breach findings (all)", kpi["total_breaches"]),
        ("Recent open findings (7d)", kpi["active_threats_7d"]),
    )
    gap = 3
    width = (pdf.epw - gap) / 2
    top = pdf.get_y() + 3
    for index, (label, count) in enumerate(labels):
        x = pdf.l_margin + (index % 2) * (width + gap)
        y = top + (index // 2) * 20
        pdf.set_fill_color(241, 245, 249)
        pdf.rect(x, y, width, 18, "F")
        pdf.set_fill_color(*pdf.accent)
        pdf.rect(x, y, 1.5, 18, "F")
        pdf.set_xy(x + 4, y + 2)
        pdf.font(9, color=MUTED)
        pdf.cell(width - 7, 5, label)
        pdf.set_xy(x + 4, y + 7)
        pdf.font(17, "B")
        pdf.cell(width - 7, 9, str(count))
    pdf.set_y(top + 41)
    if data.get("restricted"):
        pdf.paragraph("Restricted inventory only. Global catalogue excluded.", size=9)
    else:
        pdf.paragraph(
            f"{kpi['new_breach_incidents_7d']} catalogue incident(s) added by configured sources in the 7-day window. "
            "Findings concern monitored addresses or domains; catalogue incidents may not concern this organization.",
            size=9,
        )
    if hibp:
        pdf.credit()
    pdf.heading("Priority observations and actions")
    if not data["executive_summary"]["open_breaches"] and not data["executive_summary"]["open_phishing"]:
        pdf.paragraph("No open phishing or breach findings are stored at this snapshot.", size=9)
    for number, (title, action) in enumerate(priority_actions(data), 1):
        pdf.ln(2)
        pdf.paragraph(f"{number}. {title}", size=12, style="B")
        pdf.paragraph(action, size=10, color=MUTED)



def _coverage(pdf: ExecutivePDF, data: dict, presentation: ExecutivePresentation, hibp: bool, user_email: str):
    pdf.add_page()
    pdf.heading("Evidence and coverage")
    pdf.paragraph("Counts describe stored records, not unique affected accounts or people. "
                  "Recent open findings are active or under investigation and were created in the 7-day window. "
                  "A newly stored finding can concern an old incident.")
    kpi = data["kpi"]
    breach = kpi["breach_kpi"]
    summary = data["executive_summary"]
    if data.get("restricted"):
        pdf.paragraph("Only records with a verified asset link are included. Provider timestamps and global catalogue statistics are excluded.", size=9)
    else:
        pdf.paragraph(
            f"Catalogue: {breach['catalogue_incidents']} stored incident(s); {breach['undated_incidents']} "
            "without a source-added date, excluded from the 7-day count. "
            f"Sources represented: {breach['catalogue_sources']}. "
            f"Latest catalogue sync: {breach.get('catalogue_synced_at') or 'unknown'}.",
            size=9,
        )
        pdf.paragraph(
            f"Recent open phishing: {summary['recent_open_phishing']}; "
            f"recent open breach findings: {breach['active_findings_7d']}. "
            f"Exposure observations without provider observation time: {summary['undated_exposure']}.",
            size=9,
        )
    if hibp:
        pdf.credit()
    pdf.heading("Stored records and detail coverage")
    for key, label in SECTION_LABELS.items():
        info = data["truncation"]["sections"][key]
        if key in presentation.sections:
            details = f"{info['included']} shown" if info["included"] else "selected; no observations included"
        else:
            details = "summary only" if key == "dns" else "details omitted by selection"
        truncated = "; TRUNCATED input sample" if info["truncated"] else ""
        pdf.paragraph(
            f"{label}: {info['total']} total; {info['included']} collected of limit {info['limit']}; "
            f"{details}{truncated}.", size=9,
        )
    pdf.paragraph("Empty, omitted or truncated observations do not establish absence of risk. "
                  "Passive provider observations require validation. Shared infrastructure does not prove ownership. "
                  "No risk score or trend is inferred.")
    pdf.paragraph(f"Prepared by {_plain(user_email)}", size=9, color=MUTED)


def _detail_rows(data: dict, section: str):
    for row in data[section]:
        if section == "assets":
            yield (row.asset_value, row.asset_type, row.criticality, "Active" if row.is_active else "Inactive"), False
        elif section == "phishing":
            yield (row.phishing_domain, str(row.created_at)[:19], row.detection_source, row.status), False
        elif section == "breaches":
            date = "unknown" if row.metadata_incomplete else str(row.breach_date or "unknown")
            hibp = row.source_id == "hibp"
            values = (
                row.matched_email or row.matched_domain or "-",
                row.breach_name, f"{severity_label(row.severity)} / {row.status}",
                f"{row.exposure_kind} / {date}",
            )
            yield (values if hibp else values + (row.source_id or "-",)), hibp
        elif section == "exposure":
            payload = row.payload or {}
            yield (row.subject, row.matched_asset, row.source,
                   f"{payload.get('port', '-')} / {payload.get('protocol', 'unknown')}",
                   str(row.observed_at or "unknown")[:25],
                   str(row.last_seen_at or "unknown")[:25]), False


TABLE_FORMATS = {
    "assets": (("Asset", "Type", "Criticality", "Status"), (86, 36, 30, 30)),
    "phishing": (("Candidate", "Created UTC", "Source", "Status"), (67, 40, 38, 37)),
    "breaches": (("Matched asset", "Breach", "Severity / status", "Class / date", "Source"), (48, 40, 32, 32, 30)),
    "exposure": (("Subject", "Asset", "Source", "Service", "Observed UTC", "Last seen UTC"), (36, 30, 25, 24, 34, 33)),
}


def generate_executive_pdf_sync(
    file_path: str | BytesIO, data: dict, user_email: str, *, presentation: ExecutivePresentation,
) -> None:
    ensure_renderable(data)
    accent = tuple(int(presentation.accent_color[i:i + 2], 16) for i in (1, 3, 5))
    pdf = ExecutivePDF((accent[0], accent[1], accent[2]))
    hibp = bool(
        hibp_findings_in(data) or data.get("hibp_recent_incidents") or data.get("hibp_undated_incidents")
        or data["executive_summary"]["hibp_catalogue"]
    )
    pdf.add_page()
    _cover(pdf, data, presentation, hibp)
    _coverage(pdf, data, presentation, hibp, user_email)
    for section in presentation.sections:
        if not data[section]:
            continue
        if pdf.will_page_break(35):
            pdf.add_page()
        pdf.heading(SECTION_LABELS[section] + " - detail")
        info = data["truncation"]["sections"][section]
        pdf.paragraph(f"{info['included']} included / {info['total']} total; limit {info['limit']}"
                      + ("; TRUNCATED" if info["truncated"] else ""), size=9, color=MUTED)
        headings, widths = TABLE_FORMATS[section]
        if section == "phishing" and data.get("restricted"):
            headings = ("Matched asset", *headings[1:])
        pdf.data_table(headings, widths, _detail_rows(data, section))
    if isinstance(file_path, BytesIO):
        pdf.output(file_path)
        if file_path.tell() > MAX_REPORT_BYTES:
            raise ValueError("report_too_large")
        return
    os.makedirs(os.path.dirname(file_path), exist_ok=True)
    pdf.output(file_path)
    enforce_output_bound(file_path)
