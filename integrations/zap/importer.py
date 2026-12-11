"""ZAP XML report import -> findings. No requests are sent."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any

from app.services import ServiceError, upsert_finding

RISK_MAP = {"High": "High", "Medium": "Medium", "Low": "Low", "Informational": "Info", "Info": "Info"}


@dataclass
class ImportResult:
    source: str = "zap"
    imported: int = 0
    findings_created: int = 0
    errors: list[str] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"source": self.source, "imported": self.imported, "findings_created": self.findings_created, "errors": self.errors or []}


def _text(node, tag: str) -> str:
    found = node.find(tag)
    return (found.text or "").strip() if found is not None and found.text else ""


def import_zap_report(session, project_id: int, text: str) -> ImportResult:
    try:
        root = ET.fromstring(text or "")
    except ET.ParseError as exc:
        raise ServiceError(f"invalid ZAP XML: {exc}") from exc
    result = ImportResult(errors=[])
    for site in root.iter("site"):
        for alert in site.iter("alert"):
            name = _text(alert, "name") or "ZAP alert"
            risk = _text(alert, "risk")
            severity = RISK_MAP.get(risk, "Info")
            desc = _text(alert, "description")
            solution = _text(alert, "solution")
            instances = alert.findall("instance")
            for inst in instances:
                uri = _text(inst, "uri")
                method = _text(inst, "method") or "GET"
                result.imported += 1
                created = upsert_finding(
                    session, project_id,
                    title=f"[ZAP] {name}"[:300],
                    category="Imported (ZAP)",
                    endpoint=uri[:1000], method=method.upper(),
                    severity=severity, confidence=0.8,
                    description=desc or name,
                    remediation=solution,
                    evidence_payload={"source": "zap", "risk": risk, "uri": uri, "method": method},
                    source="zap", status="suspected",
                )
                if created:
                    result.findings_created += 1
            if not instances:
                result.imported += 1
                created = upsert_finding(
                    session, project_id,
                    title=f"[ZAP] {name}"[:300], category="Imported (ZAP)",
                    endpoint=site.attrib.get("name", "")[:1000], method="GET",
                    severity=severity, confidence=0.6,
                    description=desc or name, remediation=solution,
                    evidence_payload={"source": "zap", "risk": risk},
                    source="zap", status="suspected",
                )
                if created:
                    result.findings_created += 1
    session.commit()
    return result
