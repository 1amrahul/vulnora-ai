"""Evidence artefact storage.

Large artefacts live on disk. File names are generated, never taken from the
target, so a crawled URL cannot be used for path traversal.
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Any

from app.config import get_settings

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


class EvidenceError(ValueError):
    pass


def _project_dir(project_id: int) -> Path:
    base = get_settings().artifact_dir.resolve()
    target = (base / f"project_{int(project_id)}").resolve()
    if base not in target.parents and base != target:
        raise EvidenceError("artifact path escapes the artifact directory")
    target.mkdir(parents=True, exist_ok=True)
    return target


def sanitize_name(name: str) -> str:
    cleaned = _SAFE_NAME.sub("_", (name or "artifact").strip())[:60].strip("._-") or "artifact"
    return cleaned


def save_artifact(
    project_id: int,
    name: str,
    content: bytes | str,
    *,
    suffix: str = ".txt",
) -> Path:
    directory = _project_dir(project_id)
    filename = f"{sanitize_name(name)}_{uuid.uuid4().hex[:10]}{suffix}"
    path = (directory / filename).resolve()
    if directory not in path.parents:
        raise EvidenceError("artifact path escapes the project directory")
    data = content.encode("utf-8") if isinstance(content, str) else content
    path.write_bytes(data)
    return path


def save_json_artifact(project_id: int, name: str, payload: Any) -> Path:
    return save_artifact(
        project_id,
        name,
        json.dumps(payload, indent=2, default=str),
        suffix=".json",
    )


def read_artifact(path: str | Path) -> str:
    resolved = Path(path).resolve()
    base = get_settings().artifact_dir.resolve()
    if base not in resolved.parents:
        raise EvidenceError("refusing to read outside the artifact directory")
    return resolved.read_text(encoding="utf-8", errors="replace")
