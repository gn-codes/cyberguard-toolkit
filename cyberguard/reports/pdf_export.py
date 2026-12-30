"""The PDF report (ReportLab, built-in fonts only). Text is masked and escaped before it reaches the PDF engine."""
from __future__ import annotations

import io
from dataclasses import dataclass, field
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from cyberguard.core.models import SEVERITY_ORDER
from cyberguard.core.time_utils import format_local
from cyberguard.reports.safe_output import pdf_text
from cyberguard.repository.activity_repo import ActivityEntry
from cyberguard.repository.report_repo import AssessmentRow, FindingRow, RiskSummary

MAX_FINDINGS = 300
MAX_ASSESSMENTS = 25
MAX_ACTIVITY = 50
SEVERITY_COLORS = {"Critical": "#8B1A1A", "High": "#B34700", "Medium": "#8A6D00", "Low": "#2E6B34", "Info": "#2B5C99"}


@dataclass
class ReportData:
    generated_at: str
    version: str
    risk: RiskSummary
    findings: list[FindingRow]
    findings_total: int
    filter_text: str
    assessments: list[AssessmentRow]
    assessments_total: int
    activity: list[ActivityEntry]
    notes: list[str] = field(default_factory=list)


def _p(text: object, style, bold: bool = False) -> Paragraph:
    body = escape(pdf_text(text))
    return Paragraph(f"<b>{body}</b>" if bold else body, style)


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=base["Title"], fontSize=20, spaceAfter=4, alignment=0),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontSize=13, spaceBefore=10, spaceAfter=4),
        "body": ParagraphStyle("b", parent=base["BodyText"], fontSize=9.5, leading=12.5),
        "small": ParagraphStyle("s", parent=base["BodyText"], fontSize=8.5, leading=11),
        "cell": ParagraphStyle("c", parent=base["BodyText"], fontSize=8, leading=10),
        "notice": ParagraphStyle("n", parent=base["BodyText"], fontSize=9, leading=12, backColor=colors.HexColor("#FFF4CE"), borderPadding=5,
                                 spaceBefore=4, spaceAfter=6),
        "finding": ParagraphStyle("f", parent=base["BodyText"], fontSize=10, leading=13, spaceBefore=6),
    }


def _table(rows: list[list], widths: list[float], header_rows: int = 1) -> Table:
    table = Table(rows, colWidths=widths, repeatRows=header_rows)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, header_rows - 1), colors.HexColor("#E8EDF3")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#B8C0CC")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return table


def _page_number(canvas, doc) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#555555"))
    canvas.drawString(18 * mm, 10 * mm, "CyberGuard report - created locally, nothing was sent anywhere")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_pdf(data: ReportData) -> bytes:
    st = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
                            title="CyberGuard assessment report", author="CyberGuard", subject="Local security assessment report",
                            creator=f"CyberGuard {pdf_text(data.version, 20)}")
    width = A4[0] - 36 * mm
    story: list = [_p("CyberGuard assessment report", st["title"])]
    story.append(_p(f"Created {format_local(data.generated_at)} by CyberGuard {data.version} on this computer.", st["body"]))
    story.append(_p("Findings are potential issues found by fixed, documented rules, each with evidence, a confidence and its limitations. They are leads "
                    "for a review and not proof that a device is infected or compromised. Review this file before you share it: it can contain file names "
                    "and short excerpts from the logs you analysed.", st["notice"]))
    for note in data.notes:
        story.append(_p(note, st["notice"]))

    risk = data.risk
    story.append(_p("Risk summary", st["h2"]))
    story.append(_p("Open findings of the latest assessment of each kind, by severity. This is a count of potential findings, not a measurement of "
                    "compromise.", st["small"]))
    rows = [[_p(s.value, st["cell"], True) for s in reversed(SEVERITY_ORDER)], [_p(risk.by_severity.get(s.value, 0), st["cell"]) for s in reversed(SEVERITY_ORDER)]]
    story.append(_table(rows, [width / 5] * 5))
    story.append(Spacer(1, 4))
    story.append(_p(f"Highest open severity: {risk.highest or 'none'}. Open findings: {risk.open_total} ({risk.acknowledged} acknowledged).", st["body"]))
    if risk.by_module:
        story.append(_p("By module: " + "; ".join(f"{m} {n}" for m, n in risk.by_module.items()) + ".", st["body"]))
    if risk.not_run:
        story.append(_p("Not yet assessed: " + ", ".join(risk.not_run) + ".", st["body"]))
    if risk.partial_assessments:
        story.append(_p(f"{risk.partial_assessments} of the latest assessments were Partial: some checks could not be completed.", st["body"]))

    story.append(_p("Findings", st["h2"]))
    shown = data.findings[:MAX_FINDINGS]
    story.append(_p(f"{data.filter_text} {len(shown)} of {data.findings_total} finding(s) shown.", st["small"]))
    if not shown:
        story.append(_p("No findings match.", st["body"]))
    for f in shown:
        color = SEVERITY_COLORS.get(f.severity, "#333333")
        head = Paragraph(f'<font color="{color}"><b>[{escape(pdf_text(f.severity))}]</b></font> <b>{escape(pdf_text(f.title, 300))}</b>', st["finding"])
        meta = _p(f"{f.module} | {f.status} | confidence {f.confidence} | detected {format_local(f.detected_at)} | {f.kind}: {f.source or '-'}"
                  + (" | DEMO DATA" if f.is_demo else "") + ("" if f.is_current else " | older or what-if assessment"), st["small"])
        block = [head, meta]
        for label, text in (("Evidence", f.evidence), ("Recommendation", f.recommendation), ("Limitations", f.limitations)):
            if text:
                block.append(Paragraph(f"<b>{label}:</b> {escape(pdf_text(text, 700))}", st["small"]))
        story.append(KeepTogether(block))
    if data.findings_total > len(shown):
        story.append(_p(f"{data.findings_total - len(shown)} more finding(s) are not shown here. Use the CSV export for the full list.", st["notice"]))

    story.append(_p("Assessments", st["h2"]))
    arows = [[_p(h, st["cell"], True) for h in ("Started", "Kind", "Source", "Status", "Findings")]]
    for a in data.assessments[:MAX_ASSESSMENTS]:
        arows.append([_p(format_local(a.started_at), st["cell"]), _p(a.kind + (" (DEMO)" if a.is_demo else ""), st["cell"]), _p(a.source, st["cell"], False),
                      _p(a.status, st["cell"]), _p(a.finding_count, st["cell"])])
    if len(arows) == 1:
        story.append(_p("No assessments are stored.", st["body"]))
    else:
        story.append(_table(arows, [34 * mm, 38 * mm, 52 * mm, 24 * mm, width - 148 * mm]))
        if data.assessments_total > MAX_ASSESSMENTS:
            story.append(_p(f"The latest {MAX_ASSESSMENTS} of {data.assessments_total} assessments are shown.", st["small"]))

    story.append(_p("Recent activity", st["h2"]))
    story.append(_p("Actions recorded by CyberGuard (sanitized: no passwords, keys or raw log content).", st["small"]))
    crows = [[_p(h, st["cell"], True) for h in ("Time", "Module", "Action", "Outcome")]]
    for e in data.activity[:MAX_ACTIVITY]:
        crows.append([_p(format_local(e.timestamp), st["cell"]), _p(e.module, st["cell"]), _p(e.action, st["cell"]), _p(e.outcome, st["cell"])])
    story.append(_table(crows, [44 * mm, 40 * mm, 56 * mm, width - 140 * mm]) if len(crows) > 1 else _p("No activity recorded.", st["body"]))

    doc.build(story, onFirstPage=_page_number, onLaterPages=_page_number)
    return buf.getvalue()
