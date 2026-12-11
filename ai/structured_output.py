"""Structured model output handling."""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, Field, ValidationError

FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL)


class ObservationExplanation(BaseModel):
    """The only shape accepted from a model for an explanation request."""

    title: str = Field(default="", max_length=200)
    summary: str = Field(default="", max_length=2000)
    security_relevance: str = Field(default="unclear", max_length=40)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    suggested_tests: list[str] = Field(default_factory=list, max_length=10)
    limitations: str = Field(default="", max_length=1000)


def extract_json(text: str) -> Any | None:
    """Find the first JSON object or array in model output."""
    if not text:
        return None
    candidate = text.strip()
    fence = FENCE.search(candidate)
    if fence:
        candidate = fence.group(1).strip()

    for opener, closer in (("{", "}"), ("[", "]")):
        start = candidate.find(opener)
        if start == -1:
            continue
        depth = 0
        for index in range(start, len(candidate)):
            if candidate[index] == opener:
                depth += 1
            elif candidate[index] == closer:
                depth -= 1
                if depth == 0:
                    snippet = candidate[start : index + 1]
                    try:
                        return json.loads(snippet)
                    except json.JSONDecodeError:
                        break
    try:
        return json.loads(candidate)
    except json.JSONDecodeError:
        return None


def validate_explanation(text: str) -> ObservationExplanation | None:
    payload = extract_json(text)
    if payload is None:
        return None
    try:
        return ObservationExplanation.model_validate(payload)
    except ValidationError:
        return None
