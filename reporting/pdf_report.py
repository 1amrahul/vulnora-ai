"""PDF report via reportlab. Falls back to a clear error if not installed."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy.orm import Session

from app.config import get_settings
from app.services import assessment_summary, list_findings


def build_pdf_report(session: Session, project_id: int) -> bytes:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError as exc:
        raise RuntimeError("reportlab is not installed; run: pip install reportlab") from exc

    import io

    summary = assessment_summary(session, project_id)
    findings = list_findings(session, project_id)
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, topMargin=15 * mm, bottomMargin=15 * mm)
    styles = getSampleStyleSheet()
    story = []
    proj = summary["project"]
    story.append(Paragraph(f"Vulnora-AI report: {proj['name']}", styles["Title"]))
    story.append(Spacer(1, 6 * mm))
    counts = summary["counts"]
    table_data = [
        ["Metric", "Count"],
        ["Pages", str(counts.get("pages", 0))],
        ["Assets", str(counts.get("assets", 0))],
        ["Endpoints", str(counts.get("endpoints", 0))],
        ["Findings", str(counts.get("findings", 0))],
    ]
    t = Table(table_data, colWidths=[120 * mm, 40 * mm])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.grey)]))
    story.append(t)
    story.append(Spacer(1, 8 * mm))
    story.append(Paragraph("Findings", styles["Heading1"]))
    for f in findings:
        story.append(Paragraph(f"{f.severity} — {f.title}", styles["Heading3"]))
        story.append(Paragraph(f"{f.method} {f.endpoint} ({f.status}, confidence {f.confidence})", styles["Normal"]))
        story.append(Paragraph((f.description or "")[:1500], styles["Normal"]))
        if f.remediation:
            story.append(Paragraph(f"Remediation: {f.remediation[:800]}", styles["Normal"]))
        story.append(Spacer(1, 4 * mm))
    story.append(Spacer(1, 6 * mm))
    story.append(
        Paragraph(
            "Limitations: findings marked suspected or needs_validation are unconfirmed. "
            "Active tests run only with approval. Evidence is redacted.",
            styles["Normal"],
        )
    )
    doc.build(story)
    return buffer.getvalue()


def write_pdf_report(session: Session, project_id: int) -> Path:
    data = build_pdf_report(session, project_id)
    directory = get_settings().report_dir
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"project_{project_id}_report.pdf"
    path.write_bytes(data)
    return path
