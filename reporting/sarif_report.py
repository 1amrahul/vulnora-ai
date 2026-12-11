"""SARIF 2.1.0 export for CI integration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.config import get_settings
from app.services import assessment_summary, list_findings

LEVEL_MAP = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}


def build_sarif_report(session: Session, project_id: int) -> dict[str, Any]:
    summary = assessment_summary(session, project_id)
    findings = list_findings(session, project_id)
    rules = []
    seen: set[str] = set()
    results = []
    for f in findings:
        rule_id = f.category or "vulnora-finding"
        if rule_id not in seen:
            seen.add(rule_id)
            rules.append(
                {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": rule_id},
                    "fullDescription": {"text": f.description or rule_id},
                }
            )
        results.append(
            {
                "ruleId": rule_id,
                "level": LEVEL_MAP.get(f.severity, "note"),
                "message": {"text": f"{f.title} — {f.description}"[:1000]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.endpoint or "unknown"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "status": f.status,
                    "finding_id": f.id,
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Vulnora-AI",
                        "version": "0.2.0",
                        "informationUri": "https://github.com/1amrahul/vulnora-ai",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {"project": {k: str(v) for k, v in summary["project"].items()}},
            }
        ],
    }


def write_sarif_report(session: Session, project_id: int) -> Path:
    payload = build_sarif_report(session, project_id)
    directory = get_settings().report_dir
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"project_{project_id}_report.sarif.json"
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return path
