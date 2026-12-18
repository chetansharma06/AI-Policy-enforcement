"""Mock and HTTPX-backed LiteLLM providers."""

import asyncio
import json
import time
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from uuid import uuid4

import httpx
from fastapi import HTTPException

from backend.app.config import Settings, get_settings
from backend.app.pep.schemas import ChatCompletionRequest


class ModelProvider(ABC):
    """Model provider interface used by the enforcement gateway."""

    @abstractmethod
    async def complete(self, request: ChatCompletionRequest) -> dict[str, Any]:
        """Return a non-streaming OpenAI-compatible completion response."""

    @abstractmethod
    def stream(self, request: ChatCompletionRequest) -> AsyncIterator[str]:
        """Yield response text fragments."""


class MockProvider(ModelProvider):
    """Deterministic echo provider for tests and local demos."""

    async def complete(self, request: ChatCompletionRequest) -> dict[str, Any]:
        text = self._response_text(request)
        return {
            "id": f"chatcmpl-{uuid4().hex}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": request.model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": 0,
                "completion_tokens": len(text.split()),
                "total_tokens": len(text.split()),
            },
        }

    async def _stream(self, request: ChatCompletionRequest) -> AsyncIterator[str]:
        text = self._response_text(request)
        pieces = text.split(" ")
        for index, piece in enumerate(pieces):
            yield piece + (" " if index < len(pieces) - 1 else "")

    def stream(self, request: ChatCompletionRequest) -> AsyncIterator[str]:
        return self._stream(request)

    @staticmethod
    def _response_text(request: ChatCompletionRequest) -> str:
        user_messages = [message.content for message in request.messages if message.role == "user"]
        return f"Echo: {user_messages[-1] if user_messages else ''}"


class LiteLLMProvider(ModelProvider):
    """LiteLLM OpenAI-compatible HTTP gateway with bounded transient retries."""

    def __init__(
        self,
        settings: Settings | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.client = client

    def _url(self) -> str:
        return f"{self.settings.litellm_api_base.rstrip('/')}/chat/completions"

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.settings.litellm_api_key is not None:
            headers["Authorization"] = (
                f"Bearer {self.settings.litellm_api_key.get_secret_value()}"
            )
        return headers

    @staticmethod
    def _payload(request: ChatCompletionRequest) -> dict[str, Any]:
        payload = request.model_dump(exclude_none=True)
        payload.pop("metadata", None)
        return payload

    async def _request(
        self, payload: dict[str, Any]
    ) -> httpx.Response:
        if self.client is not None:
            return await self.client.post(
                self._url(),
                json=payload,
                headers=self._headers(),
                timeout=self.settings.litellm_timeout_ms / 1000,
            )
        async with httpx.AsyncClient(
            timeout=self.settings.litellm_timeout_ms / 1000
        ) as client:
            return await client.post(self._url(), json=payload, headers=self._headers())

    @asynccontextmanager
    async def _client_context(self) -> AsyncIterator[httpx.AsyncClient]:
        if self.client is not None:
            yield self.client
        else:
            async with httpx.AsyncClient(
                timeout=self.settings.litellm_timeout_ms / 1000
            ) as client:
                yield client

    async def complete(self, request: ChatCompletionRequest) -> dict[str, Any]:
        payload = self._payload(request)
        for attempt in range(self.settings.litellm_retries + 1):
            try:
                response = await self._request(payload)
                if response.status_code == 429 or response.status_code >= 500:
                    if attempt < self.settings.litellm_retries:
                        await asyncio.sleep(0.1 * (2**attempt))
                        continue
                response.raise_for_status()
                result = response.json()
                if not isinstance(result, dict):
                    raise ValueError("LiteLLM returned an invalid completion")
                return result
            except httpx.TransportError:
                if attempt >= self.settings.litellm_retries:
                    raise
                await asyncio.sleep(0.1 * (2**attempt))
        raise RuntimeError("LiteLLM retries exhausted")

    async def _stream(self, request: ChatCompletionRequest) -> AsyncIterator[str]:
        payload = self._payload(request)
        payload["stream"] = True
        for attempt in range(self.settings.litellm_retries + 1):
            yielded = False
            try:
                async with self._client_context() as client:
                    async with client.stream(
                        "POST",
                        self._url(),
                        json=payload,
                        headers=self._headers(),
                        timeout=self.settings.litellm_timeout_ms / 1000,
                    ) as response:
                        if (
                            (response.status_code == 429 or response.status_code >= 500)
                            and attempt < self.settings.litellm_retries
                        ):
                            await response.aread()
                            await asyncio.sleep(0.1 * (2**attempt))
                            continue
                        response.raise_for_status()
                        async for line in response.aiter_lines():
                            if not line.startswith("data:"):
                                continue
                            data = line[5:].strip()
                            if data == "[DONE]":
                                return
                            chunk = json.loads(data)
                            choices = chunk.get("choices", [])
                            if not choices:
                                continue
                            content = choices[0].get("delta", {}).get("content")
                            if content:
                                yielded = True
                                yield str(content)
                return
            except httpx.TransportError:
                if yielded or attempt >= self.settings.litellm_retries:
                    raise
                await asyncio.sleep(0.1 * (2**attempt))
        raise RuntimeError("LiteLLM streaming retries exhausted")

    def stream(self, request: ChatCompletionRequest) -> AsyncIterator[str]:
        return self._stream(request)


def get_model_provider(model: str, settings: Settings | None = None) -> ModelProvider:
    """Create the configured provider after enforcing the model registry allow-list."""
    runtime = settings or get_settings()
    if model not in runtime.allowed_models:
        raise HTTPException(status_code=400, detail="Model is not present in the model registry")
    if runtime.model_provider == "mock":
        return MockProvider()
    if runtime.model_provider == "litellm":
        return LiteLLMProvider(runtime)
    raise HTTPException(status_code=503, detail="Configured model provider is unavailable")
