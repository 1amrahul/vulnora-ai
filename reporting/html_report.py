"""HTML report generation."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy.orm import Session

from app.config import get_settings
from app.services import ServiceError, assessment_summary, list_findings

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"

_env = Environment(
    loader=FileSystemLoader(str(TEMPLATE_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
)


def build_html_report(session: Session, project_id: int) -> str:
    summary = assessment_summary(session, project_id)
    findings = list_findings(session, project_id)
    template = _env.get_template("report.html")
    return template.render(
        project=summary["project"],
        summary=summary,
        findings=findings,
        generated_at=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    )


def write_html_report(session: Session, project_id: int) -> Path:
    html = build_html_report(session, project_id)
    directory = get_settings().report_dir
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"project_{project_id}_report.html"
    path.write_text(html, encoding="utf-8")
    return path


__all__ = ["ServiceError", "build_html_report", "write_html_report"]
