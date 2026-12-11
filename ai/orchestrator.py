"""AI orchestration: provider selection, redaction and structured results.

The AI layer only explains and suggests. It cannot approve tests, change scope
or write confirmed findings.
"""

from __future__ import annotations

import logging
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.config import Settings, get_settings
from ai.providers.base import AIProviderError, Provider
from ai.providers.cloud import CloudProvider
from ai.providers.ollama import OllamaProvider
from ai.redaction import redact_text
from ai.structured_output import ObservationExplanation

logger = logging.getLogger(__name__)

PROMPT_DIR = Path(__file__).resolve().parent / "prompts"
PROMPT_VERSION = "2026-12-01.1"


def load_prompt(name: str) -> str:
    path = PROMPT_DIR / name
    try:
        return path.read_text(encoding="utf-8")
    except OSError:  # pragma: no cover - packaging problem
        logger.error("prompt file missing: %s", path)
        return ""


class AIOrchestrator:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.ollama = OllamaProvider(
            self.settings.ollama_host,
            self.settings.ollama_model,
            timeout=self.settings.ai_timeout_seconds,
            max_tokens=self.settings.ai_max_tokens,
        )
        self.cloud = CloudProvider(
            self.settings.cloud_base_url,
            self.settings.cloud_api_key,
            self.settings.cloud_model,
            timeout=self.settings.ai_timeout_seconds,
            max_tokens=self.settings.ai_max_tokens,
        )

    # -- routing -------------------------------------------------------------
    def candidates(self) -> list[Provider]:
        mode = (self.settings.ai_mode or "local").lower()
        if mode == "cloud":
            return [self.cloud]
        if mode == "hybrid":
            return [self.ollama, self.cloud]
        return [self.ollama]

    def active_provider(self) -> Provider | None:
        for provider in self.candidates():
            if provider.configured:
                return provider
        return None

    def health(self) -> list[dict[str, object]]:
        results: list[dict[str, object]] = []
        for provider in (self.ollama, self.cloud):
            try:
                results.append(provider.health_check().as_dict())
            except Exception as exc:  # noqa: BLE001 - health must never crash
                results.append(
                    {
                        "name": provider.name,
                        "configured": provider.configured,
                        "available": False,
                        "detail": str(exc),
                    }
                )
        results.append({"mode": self.settings.ai_mode, "prompt_version": PROMPT_VERSION})
        return results

    # -- explanation ---------------------------------------------------------
    def explain(
        self,
        kind: str,
        observation: str,
        *,
        context: str = "",
    ) -> dict[str, Any]:
        provider = self.active_provider()
        if provider is None:
            return {
                "ok": False,
                "error": "No AI provider is configured. Set AI mode and provider settings.",
                "explanation": None,
            }

        payload = observation if not context else f"{observation}\n\nContext:\n{context}"
        redactions = 0
        if provider.is_cloud and self.settings.ai_redact_before_cloud:
            payload, redactions = redact_text(payload)

        system_prompt = load_prompt("system_policy.txt")
        user_prompt = load_prompt("explain_observation.txt").format(
            kind=kind.strip()[:80], observation=payload[:12000]
        )

        try:
            explanation: ObservationExplanation | None = provider.generate_structured(
                ObservationExplanation, system_prompt, user_prompt
            )
        except AIProviderError as exc:  # already logged by the provider
            return {"ok": False, "error": str(exc), "explanation": None}

        if explanation is None:
            return {
                "ok": False,
                "error": "The model did not return a valid structured answer.",
                "explanation": None,
            }

        return {
            "ok": True,
            "provider": provider.name,
            "model": provider.model,
            "prompt_version": PROMPT_VERSION,
            "redactions": redactions,
            "is_suggestion_only": True,
            "explanation": explanation.model_dump(),
        }


@lru_cache
def get_orchestrator() -> AIOrchestrator:
    return AIOrchestrator()
