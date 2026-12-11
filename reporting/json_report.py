"""JSON report generation for tooling and regression comparisons."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.config import get_settings
from app.services import assessment_summary, list_findings


def build_json_report(session: Session, project_id: int) -> dict[str, Any]:
    summary = assessment_summary(session, project_id)
    findings = []
    for finding in list_findings(session, project_id):
        findings.append(
            {
                "id": finding.id,
                "title": finding.title,
                "category": finding.category,
                "endpoint": finding.endpoint,
                "method": finding.method,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "status": finding.status,
                "description": finding.description,
                "impact": finding.impact,
                "remediation": finding.remediation,
                "reproduction_steps": finding.reproduction_steps,
                "source": finding.source,
                "ai_generated": finding.ai_generated,
                "evidence": [
                    {
                        "kind": evidence.kind,
                        "summary": evidence.summary,
                        "artifact_path": evidence.artifact_path,
                        "sanitized": evidence.sanitized,
                    }
                    for evidence in finding.evidence
                ],
            }
        )
    return {
        "tool": "Vulnora-AI",
        "report_version": "0.1",
        "project": {
            "id": summary["project"]["id"],
            "name": summary["project"]["name"],
            "roots": summary["project"]["roots"],
        },
        "summary": {
            "counts": summary["counts"],
            "findings_by_severity": summary["findings_by_severity"],
            "findings_by_status": summary["findings_by_status"],
        },
        "findings": findings,
        "limitations": [
            "Findings marked suspected or needs_validation are unconfirmed.",
            "Passive checks only; no active exploitation was performed.",
        ],
    }


def write_json_report(session: Session, project_id: int) -> Path:
    payload = build_json_report(session, project_id)
    directory = get_settings().report_dir
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"project_{project_id}_report.json"
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return path
