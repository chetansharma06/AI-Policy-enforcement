"""Synchronous client and tool decorator for the NovaRetail policy gateway."""

from __future__ import annotations

import inspect
import json
from collections.abc import Callable, Iterator
from functools import wraps
from typing import Any, TypeVar

import httpx

F = TypeVar("F", bound=Callable[..., Any])


class PolicyGatewayError(RuntimeError):
    """Raised when the gateway rejects a request or returns an invalid response."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class PolicyDeniedError(PolicyGatewayError):
    """Raised when a tool call is denied or requires escalation."""

    def __init__(self, status_code: int, code: str, message: str, decision_id: str | None):
        super().__init__(status_code, code, message)
        self.decision_id = decision_id


class PolicyClient:
    """HTTP client for chat completions and agent tool checks."""

    def __init__(
        self,
        base_url: str,
        *,
        api_key: str | None = None,
        bearer_token: str | None = None,
        user_id: str | None = None,
        agent_id: str = "python-sdk",
        timeout: float = 30,
        client: httpx.Client | None = None,
    ) -> None:
        if not api_key and not bearer_token:
            raise ValueError("Provide either an API key or a bearer token")
        self.base_url = base_url.rstrip("/")
        self.user_id = user_id
        self.agent_id = agent_id
        self._owns_client = client is None
        self._client = client or httpx.Client(timeout=timeout)
        if api_key:
            self._client.headers["X-API-Key"] = api_key
        else:
            self._client.headers["Authorization"] = f"Bearer {bearer_token}"

    def close(self) -> None:
        """Close the underlying HTTP client when owned by this instance."""
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> PolicyClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @staticmethod
    def _raise_gateway_error(response: httpx.Response) -> None:
        if response.is_success:
            return
        try:
            body = response.json()
        except ValueError:
            body = {}
        error = body.get("error", {}) if isinstance(body, dict) else {}
        code = str(error.get("code", "gateway_error"))
        message = str(error.get("reason", error.get("message", response.text)))
        error_type = PolicyDeniedError if code.startswith("policy_") else PolicyGatewayError
        if error_type is PolicyDeniedError:
            raise PolicyDeniedError(
                response.status_code,
                code,
                message,
                error.get("decision_id"),
            )
        raise PolicyGatewayError(response.status_code, code, message)

    def chat_completions(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        stream: bool = False,
        **options: Any,
    ) -> dict[str, Any] | Iterator[dict[str, Any]]:
        """Call the OpenAI-compatible chat-completions endpoint."""
        payload = {
            "model": model,
            "messages": messages,
            "stream": stream,
            **options,
        }
        url = f"{self.base_url}/v1/chat/completions"
        if not stream:
            response = self._client.post(url, json=payload)
            self._raise_gateway_error(response)
            return response.json()
        return self._stream(url, payload)

    def _stream(self, url: str, payload: dict[str, Any]) -> Iterator[dict[str, Any]]:
        with self._client.stream("POST", url, json=payload) as response:
            self._raise_gateway_error(response)
            for line in response.iter_lines():
                if not line.startswith("data:"):
                    continue
                data = line[5:].strip()
                if data == "[DONE]":
                    return
                try:
                    chunk = json.loads(data)
                except json.JSONDecodeError as exc:
                    raise PolicyGatewayError(
                        response.status_code,
                        "invalid_stream_chunk",
                        "Gateway returned an invalid stream chunk",
                    ) from exc
                if "error" in chunk:
                    error = chunk["error"]
                    code = str(error.get("code", "gateway_error"))
                    message = str(
                        error.get("reason", error.get("message", "Stream was rejected"))
                    )
                    if code.startswith("policy_"):
                        raise PolicyDeniedError(
                            response.status_code,
                            code,
                            message,
                            error.get("decision_id"),
                        )
                    raise PolicyGatewayError(response.status_code, code, message)
                yield chunk

    def check_tool_call(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        """Check tool arguments; callers must execute only the returned safe arguments."""
        if self.user_id is None:
            raise ValueError("user_id is required to check a tool call")
        response = self._client.post(
            f"{self.base_url}/api/v1/tool-calls/check",
            json={
                "agent_id": self.agent_id,
                "user_id": self.user_id,
                "tool_name": tool_name,
                "arguments": arguments,
            },
        )
        self._raise_gateway_error(response)
        result = response.json()
        if not result.get("allowed"):
            decision = result.get("decision", {})
            raise PolicyDeniedError(
                response.status_code,
                "policy_denied",
                decision.get("reason", "Tool call was not allowed"),
                decision.get("decision_id"),
            )
        return result


def enforce_tool(
    client: PolicyClient,
    *,
    tool_name: str | None = None,
) -> Callable[[F], F]:
    """Check bound tool arguments and substitute any redacted values before execution."""

    def decorate(function: F) -> F:
        signature = inspect.signature(function)
        parameter_names = list(signature.parameters)
        first_is_receiver = bool(parameter_names) and parameter_names[0] in {"self", "cls"}

        @wraps(function)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            arguments = dict(bound.arguments)
            receiver = parameter_names[0] if first_is_receiver else None
            if receiver is not None:
                arguments.pop(receiver, None)
            result = client.check_tool_call(
                tool_name=tool_name or function.__name__,
                arguments=arguments,
            )
            safe_arguments = result.get("redacted_arguments")
            if safe_arguments is not None:
                if not isinstance(safe_arguments, dict):
                    raise PolicyGatewayError(
                        502,
                        "invalid_redacted_arguments",
                        "Gateway returned invalid redacted tool arguments",
                    )
                for name, value in safe_arguments.items():
                    if name in bound.arguments and name != receiver:
                        bound.arguments[name] = value
            return function(*bound.args, **bound.kwargs)

        return wrapped  # type: ignore[return-value]

    return decorate
