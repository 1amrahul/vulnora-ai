"""Ollama local provider."""

from __future__ import annotations

import json

import httpx

from ai.providers.base import AIProviderError, Provider, ProviderHealth


class OllamaProvider(Provider):
    name = "ollama"
    is_cloud = False

    def __init__(
        self,
        host: str,
        model: str,
        *,
        timeout: float = 60.0,
        max_tokens: int = 1200,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        super().__init__(model, timeout=timeout, max_tokens=max_tokens)
        self.host = (host or "http://127.0.0.1:11434").rstrip("/")
        self._transport = transport

    def _client(self) -> httpx.Client:
        return httpx.Client(timeout=self.timeout, transport=self._transport)

    def _generate(self, system_prompt: str, user_prompt: str, json_schema: dict | None) -> str:
        payload: dict[str, object] = {
            "model": self.model,
            "stream": False,
            "options": {"temperature": 0.1, "num_predict": self.max_tokens},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if json_schema is not None:
            payload["format"] = json_schema
        try:
            with self._client() as client:
                response = client.post(f"{self.host}/api/chat", json=payload)
                response.raise_for_status()
                document = response.json()
        except (httpx.HTTPError, json.JSONDecodeError, ValueError) as exc:
            raise AIProviderError(f"ollama request failed: {exc}") from exc
        message = document.get("message") or {}
        return str(message.get("content", ""))

    def health_check(self) -> ProviderHealth:
        if not self.configured:
            return ProviderHealth(self.name, configured=False, available=False, detail="model not set")
        try:
            with self._client() as client:
                response = client.get(f"{self.host}/api/tags")
                response.raise_for_status()
                document = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            return ProviderHealth(
                self.name, configured=True, available=False, model=self.model, detail=str(exc)
            )
        names = {str(model.get("name", "")) for model in document.get("models", [])}
        available = not names or any(name.startswith(self.model) for name in names)
        detail = "model available" if available else f"model not pulled; run: ollama pull {self.model}"
        return ProviderHealth(
            self.name, configured=True, available=available, model=self.model, detail=detail
        )
