"""Provider-independent AI interface.

Every provider returns text that is validated against a Pydantic model. Model
output is a suggestion; it never creates a confirmed finding and never changes
scope.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from ai.structured_output import extract_json

logger = logging.getLogger(__name__)

T = TypeVar("T", bound=BaseModel)


@dataclass(frozen=True)
class ProviderHealth:
    name: str
    configured: bool
    available: bool
    model: str = ""
    detail: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "configured": self.configured,
            "available": self.available,
            "model": self.model,
            "detail": self.detail,
        }


class AIProviderError(RuntimeError):
    pass


class Provider(ABC):
    name = "base"
    is_cloud = False

    def __init__(self, model: str, *, timeout: float = 60.0, max_tokens: int = 1200) -> None:
        self.model = model
        self.timeout = timeout
        self.max_tokens = max_tokens

    @property
    def configured(self) -> bool:
        return bool(self.model)

    @abstractmethod
    def _generate(self, system_prompt: str, user_prompt: str, json_schema: dict | None) -> str:
        """Send one prompt and return the raw model text."""

    @abstractmethod
    def health_check(self) -> ProviderHealth:
        """Report whether the provider can be used right now."""

    def model_info(self) -> dict[str, object]:
        return {
            "name": self.name,
            "model": self.model,
            "is_cloud": self.is_cloud,
            "configured": self.configured,
            "max_tokens": self.max_tokens,
            "timeout_seconds": self.timeout,
        }

    def generate_structured(
        self,
        model_cls: type[T],
        system_prompt: str,
        user_prompt: str,
    ) -> T | None:
        schema = model_cls.model_json_schema()
        try:
            raw = self._generate(system_prompt, user_prompt, schema)
        except AIProviderError as exc:
            logger.warning("provider %s failed: %s", self.name, exc)
            return None
        payload = extract_json(raw)
        if payload is None:
            logger.warning("provider %s returned no JSON object", self.name)
            return None
        try:
            return model_cls.model_validate(payload)
        except ValidationError as exc:
            logger.warning("provider %s returned invalid structure: %s", self.name, exc)
            return None
