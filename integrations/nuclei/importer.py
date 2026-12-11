"""Nuclei JSON / JSONL import -> findings. No requests are sent."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from app.services import ServiceError, upsert_finding

SEVERITY_MAP = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info", "informational": "Info"}


@dataclass
class ImportResult:
    source: str = "nuclei"
    imported: int = 0
    findings_created: int = 0
    errors: list[str] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"source": self.source, "imported": self.imported, "findings_created": self.findings_created, "errors": self.errors or []}


def _rows(text: str) -> list[dict[str, Any]]:
    stripped = (text or "").strip()
    if not stripped:
        raise ServiceError("empty Nuclei output")
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        rows = []
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        if not rows:
            raise ServiceError("Nuclei output is not valid JSON or JSONL")
        return [r for r in rows if isinstance(r, dict)]
    if isinstance(data, dict):
        # Some exports wrap results in a list under a key.
        for key in ("results", "findings", "items"):
            if isinstance(data.get(key), list):
                return [r for r in data[key] if isinstance(r, dict)]
        return [data]
    if isinstance(data, list):
        return [r for r in data if isinstance(r, dict)]
    raise ServiceError("Nuclei output must be a JSON object, array, or JSONL")


def import_nuclei_report(session, project_id: int, text: str) -> ImportResult:
    result = ImportResult(errors=[])
    for row in _rows(text):
        result.imported += 1
        info = row.get("info") if isinstance(row.get("info"), dict) else {}
        name = str(info.get("name") or row.get("template-id") or row.get("templateID") or "Nuclei finding")
        severity_raw = str(info.get("severity") or row.get("severity") or "info").lower()
        severity = SEVERITY_MAP.get(severity_raw, "Info")
        host = str(row.get("host") or row.get("url") or "")
        matched = str(row.get("matched-at") or row.get("matched_at") or host)
        endpoint = matched or host
        description = str(info.get("description") or row.get("description") or name)
        remediation = str(info.get("remediation") or "")
        created = upsert_finding(
            session, project_id,
            title=f"[Nuclei] {name}"[:300],
            category="Imported (Nuclei)",
            endpoint=endpoint[:1000], method="GET",
            severity=severity, confidence=0.85,
            description=description, remediation=remediation,
            evidence_payload={"source": "nuclei", "template": row.get("template-id") or row.get("templateID"), "matched_at": matched, "host": host},
            source="nuclei", status="suspected",
        )
        if created:
            result.findings_created += 1
    session.commit()
    return result
