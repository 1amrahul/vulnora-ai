"""AI provider interface, structured output and redaction."""

from __future__ import annotations

import json

import httpx

from ai.orchestrator import AIOrchestrator
from ai.providers.base import Provider, ProviderHealth
from ai.providers.ollama import OllamaProvider
from ai.redaction import redact_payload, redact_text
from ai.structured_output import ObservationExplanation, extract_json
from app.config import Settings

VALID = {
    "title": "Missing CSP",
    "summary": "A CSP header was not present.",
    "security_relevance": "medium",
    "confidence": 0.6,
    "suggested_tests": ["Re-check after change"],
    "limitations": "No browser confirmation.",
}


def ollama_transport(content: str) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"message": {"content": content}})

    return httpx.MockTransport(handler)


def test_ollama_returns_validated_structure() -> None:
    provider = OllamaProvider(
        "http://127.0.0.1:11434",
        "test-model",
        transport=ollama_transport(json.dumps(VALID)),
    )
    result = provider.generate_structured(ObservationExplanation, "system", "user")
    assert isinstance(result, ObservationExplanation)
    assert result.title == "Missing CSP"
    assert result.confidence == 0.6


def test_ollama_returns_none_for_invalid_json() -> None:
    provider = OllamaProvider(
        "http://127.0.0.1:11434", "test-model", transport=ollama_transport("not json")
    )
    assert provider.generate_structured(ObservationExplanation, "system", "user") is None


def test_ollama_returns_none_when_schema_is_wrong() -> None:
    provider = OllamaProvider(
        "http://127.0.0.1:11434",
        "test-model",
        transport=ollama_transport(json.dumps({"confidence": "high"})),
    )
    assert provider.generate_structured(ObservationExplanation, "system", "user") is None


def test_extract_json_handles_fenced_output() -> None:
    payload = extract_json('```json\n{"a": 1}\n```')
    assert payload == {"a": 1}


def test_redaction_removes_secret_and_auth_headers() -> None:
    text = (
        "key AKIAIOSFODNN7EXAMPLE and Authorization: Bearer abc123\n"
        "contact analyst@example.com"
    )
    redacted, count = redact_text(text)
    assert count >= 2
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "analyst@example.com" not in redacted
    assert "[REDACTED" in redacted


def test_redact_payload_walks_structures() -> None:
    payload = {"headers": {"cookie": "session=abc"}, "items": ["AKIAIOSFODNN7EXAMPLE"]}
    cleaned, count = redact_payload(payload)
    assert cleaned["headers"]["cookie"] == "[REDACTED]"
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(cleaned)
    assert count >= 2


class RecordingProvider(Provider):
    name = "recording"
    is_cloud = True

    def __init__(self) -> None:
        super().__init__("recording-model")
        self.prompts: list[str] = []

    def _generate(self, system_prompt: str, user_prompt: str, json_schema: dict | None) -> str:
        self.prompts.append(user_prompt)
        return json.dumps(VALID)

    def health_check(self) -> ProviderHealth:
        return ProviderHealth(self.name, True, True, "recording-model")


def test_orchestrator_redacts_before_a_cloud_call() -> None:
    orchestrator = AIOrchestrator(
        settings=Settings(
            ai_mode="cloud",
            cloud_base_url="https://api.example.com/v1",
            cloud_api_key="test-key",
            cloud_model="cloud-model",
            ai_redact_before_cloud=True,
        )
    )
    recorder = RecordingProvider()
    orchestrator.cloud = recorder

    result = orchestrator.explain("http transaction", "cookie AKIAIOSFODNN7EXAMPLE")

    assert result["ok"] is True
    assert result["is_suggestion_only"] is True
    assert result["redactions"] >= 1
    assert recorder.prompts and "AKIAIOSFODNN7EXAMPLE" not in recorder.prompts[0]


def test_orchestrator_reports_missing_provider() -> None:
    orchestrator = AIOrchestrator(
        settings=Settings(ai_mode="local", ollama_model="", cloud_api_key="", cloud_model="")
    )
    result = orchestrator.explain("observation", "something")
    assert result["ok"] is False
    assert "No AI provider" in result["error"]
