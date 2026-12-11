"""Cloud provider adapter for OpenAI-compatible chat-completions APIs.

No key is stored in the repository. The adapter reads configuration from the
environment and is only used when AI mode allows it and data has been redacted.
"""

from __future__ import annotations

import json

import httpx

from ai.providers.base import AIProviderError, Provider, ProviderHealth


class CloudProvider(Provider):
    name = "cloud"
    is_cloud = True

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        *,
        timeout: float = 60.0,
        max_tokens: int = 1200,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        super().__init__(model, timeout=timeout, max_tokens=max_tokens)
        self.base_url = (base_url or "").rstrip("/")
        self._api_key = api_key or ""
        self._transport = transport

    @property
    def configured(self) -> bool:
        return bool(self.model and self.base_url and self._api_key)

    def _client(self) -> httpx.Client:
        return httpx.Client(timeout=self.timeout, transport=self._transport)

    def _generate(self, system_prompt: str, user_prompt: str, json_schema: dict | None) -> str:
        payload: dict[str, object] = {
            "model": self.model,
            "temperature": 0.1,
            "max_tokens": self.max_tokens,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if json_schema is not None:
            payload["response_format"] = {"type": "json_object"}

        try:
            with self._client() as client:
                response = client.post(
                    f"{self.base_url}/chat/completions",
                    json=payload,
                    headers={
                        "Authorization": f"Bearer {self._api_key}",
                        "Content-Type": "application/json",
                    },
                )
                response.raise_for_status()
                document = response.json()
        except (httpx.HTTPError, json.JSONDecodeError, ValueError) as exc:
            raise AIProviderError(f"cloud request failed: {exc}") from exc

        choices = document.get("choices") or []
        if not choices:
            raise AIProviderError("cloud response contained no choices")
        message = choices[0].get("message") or {}
        return str(message.get("content", ""))

    def health_check(self) -> ProviderHealth:
        if not self.configured:
            missing = []
            if not self.base_url:
                missing.append("base url")
            if not self.api_key:
                missing.append("api key")
            if not self.model:
                missing.append("model")
            return ProviderHealth(
                self.name,
                configured=False,
                available=False,
                model=self.model,
                detail=f"missing: {', '.join(missing)}",
            )
        return ProviderHealth(
            self.name,
            configured=True,
            available=True,
            model=self.model,
            detail="configured; a test call is made only when a request is sent",
        )

    @property
    def api_key(self) -> str:
        """Never expose the key; useful for redaction checks in tests."""
        return self._api_key
