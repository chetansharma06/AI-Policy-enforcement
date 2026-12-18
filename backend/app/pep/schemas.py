"""OpenAI-compatible chat and tool-check request contracts."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from backend.app.schemas import DecisionResponse


class ChatMessage(BaseModel):
    model_config = ConfigDict(extra="allow")

    role: Literal["system", "developer", "user", "assistant", "tool"]
    content: str
    name: str | None = None
    tool_call_id: str | None = None


class ChatCompletionRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    model: str
    messages: list[ChatMessage] = Field(min_length=1, max_length=200)
    stream: bool = False
    temperature: float | None = Field(default=None, ge=0, le=2)
    max_tokens: int | None = Field(default=None, gt=0, le=32768)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ToolCallCheckRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=160)
    user_id: str = Field(min_length=1, max_length=36)
    tool_name: str = Field(min_length=1, max_length=160)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolCallCheckResponse(BaseModel):
    decision: DecisionResponse
    allowed: bool
    redacted_arguments: dict[str, Any] | None = None
    audit_marker: str | None = None


class ChatCompletionResponse(BaseModel):
    id: str
    object: Literal["chat.completion"] = "chat.completion"
    created: int
    model: str
    choices: list[dict[str, Any]]
    usage: dict[str, int]
