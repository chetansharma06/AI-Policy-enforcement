"""Focused SDK tests for safe tool argument substitution and policy errors."""

import json

import httpx
import pytest

from sdk.novaretail_policy import PolicyClient, PolicyDeniedError, enforce_tool


def test_enforce_tool_substitutes_redacted_arguments_before_calling_function():
    def handle(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/tool-calls/check"
        assert json.loads(request.content)["arguments"] == {
            "email": "jane.doe@example.com"
        }
        return httpx.Response(
            200,
            json={
                "allowed": True,
                "redacted_arguments": {"email": "[REDACTED:PII]"},
                "decision": {"effect": "REDACT"},
            },
        )

    client = PolicyClient(
        "http://policy.local",
        api_key="test-key",
        user_id="user-1",
        client=httpx.Client(transport=httpx.MockTransport(handle)),
    )
    received: list[str] = []

    @enforce_tool(client, tool_name="lookup_customer")
    def lookup(email: str) -> str:
        received.append(email)
        return email

    assert lookup("jane.doe@example.com") == "[REDACTED:PII]"
    assert received == ["[REDACTED:PII]"]
    client.close()


def test_enforce_tool_never_calls_function_when_gateway_denies():
    def handle(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            json={
                "error": {
                    "code": "policy_denied",
                    "reason": "Tool is restricted",
                    "decision_id": "decision-1",
                }
            },
        )

    client = PolicyClient(
        "http://policy.local",
        api_key="test-key",
        user_id="user-1",
        client=httpx.Client(transport=httpx.MockTransport(handle)),
    )
    called = False

    @enforce_tool(client, tool_name="export_customer_db")
    def export() -> None:
        nonlocal called
        called = True

    with pytest.raises(PolicyDeniedError) as error:
        export()

    assert error.value.decision_id == "decision-1"
    assert called is False
    client.close()


def test_chat_client_supports_openai_compatible_non_streaming_request():
    def handle(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/chat/completions"
        assert request.headers["X-API-Key"] == "test-key"
        assert json.loads(request.content)["model"] == "mock"
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    client = PolicyClient(
        "http://policy.local",
        api_key="test-key",
        client=httpx.Client(transport=httpx.MockTransport(handle)),
    )

    result = client.chat_completions(
        model="mock",
        messages=[{"role": "user", "content": "hello"}],
    )

    assert result["choices"][0]["message"]["content"] == "ok"
    client.close()

