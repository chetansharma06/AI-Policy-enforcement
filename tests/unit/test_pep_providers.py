"""Provider tests using only the HTTPX mock transport."""

import asyncio
import json

import httpx
import pytest
from fastapi import HTTPException

from backend.app.config import Settings
from backend.app.pep.providers import LiteLLMProvider, get_model_provider
from backend.app.pep.schemas import ChatCompletionRequest


def _settings(**overrides) -> Settings:
    return Settings(
        _env_file=None,
        jwt_secret="test-signing-key-that-is-at-least-32-bytes",
        model_registry="mock",
        litellm_api_base="http://litellm.test/v1",
        litellm_retries=1,
        litellm_timeout_ms=1000,
        **overrides,
    )


def test_litellm_provider_retries_transient_server_error():
    calls = 0

    def handle(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(503, json={"error": "temporarily unavailable"})
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
            provider = LiteLLMProvider(_settings(), client)
            request = ChatCompletionRequest(
                model="mock",
                messages=[{"role": "user", "content": "hello"}],
            )
            return await provider.complete(request)

    response = asyncio.run(run())

    assert calls == 2
    assert response["choices"][0]["message"]["content"] == "ok"


def test_provider_factory_rejects_models_outside_registry():
    with pytest.raises(HTTPException) as error:
        get_model_provider("not-registered", _settings())

    assert error.value.status_code == 400


def test_litellm_provider_sends_compatible_request_payload():
    received: list[dict] = []

    def handle(request: httpx.Request) -> httpx.Response:
        received.append(json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
            provider = LiteLLMProvider(_settings(), client)
            request = ChatCompletionRequest(
                model="mock",
                messages=[{"role": "user", "content": "hello"}],
            )
            await provider.complete(request)

    asyncio.run(run())

    assert received == [
        {
            "model": "mock",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": False,
        }
    ]
