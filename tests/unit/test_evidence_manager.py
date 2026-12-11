"""Evidence artefact storage."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.evidence_manager import (
    EvidenceError,
    read_artifact,
    sanitize_name,
    save_artifact,
    save_json_artifact,
)


def test_save_and_read_artifact() -> None:
    path = save_artifact(7, "header check", "evidence text")
    assert path.exists()
    assert read_artifact(path) == "evidence text"
    assert path.parent.name == "project_7"


def test_save_json_artifact() -> None:
    path = save_json_artifact(7, "payload", {"a": [1, 2]})
    assert path.suffix == ".json"
    assert '"a"' in read_artifact(path)


def test_sanitize_name_strips_separators() -> None:
    assert sanitize_name("../evil name") == "evil_name"
    assert sanitize_name("") == "artifact"


def test_read_refuses_outside_paths(tmp_path) -> None:
    target = tmp_path / "outside.txt"
    target.write_text("x")
    with pytest.raises(EvidenceError):
        read_artifact(target)


def test_project_identifier_is_coerced() -> None:
    path = save_artifact(3, "x", b"y")
    assert Path(path).parts[-2] == "project_3"
