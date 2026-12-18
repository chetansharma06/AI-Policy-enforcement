"""Common evaluator contract, pure-Python implementation, OPA client, and selection."""

import asyncio
import hashlib
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

import httpx
from pydantic import ValidationError

from backend.app.config import get_settings
from backend.app.models import PolicyVersion
from backend.app.pdp.compiler import compile_policy
from backend.app.policies.schema import PolicyDocument, validate_policy_yaml
from backend.app.schemas import DecisionEffect

_PRECEDENCE = {
    DecisionEffect.DENY: 4,
    DecisionEffect.ESCALATE: 3,
    DecisionEffect.REDACT: 2,
    DecisionEffect.ALLOW: 1,
}


class PolicyEvaluator(ABC):
    """Evaluator contract used by the PDP."""

    name: str

    @abstractmethod
    async def evaluate(
        self, request: dict[str, Any], policy_version: PolicyVersion
    ) -> "EvaluatorDecision":
        """Evaluate a normalized request using one policy version."""


@dataclass(frozen=True)
class EvaluatorDecision:
    effect: DecisionEffect
    reason: str
    matched_rule_ids: list[str]


def _load_policy(policy_version: PolicyVersion) -> PolicyDocument:
    actual_checksum = hashlib.sha256(policy_version.content.encode("utf-8")).hexdigest()
    if policy_version.checksum and actual_checksum != policy_version.checksum:
        raise ValueError("Policy version checksum does not match its YAML content")
    policy, errors = validate_policy_yaml(policy_version.content)
    if errors or policy is None:
        raise ValueError(f"Invalid active policy: {'; '.join(errors)}")
    return policy


def _conditions_match(conditions: Any, request: dict[str, Any]) -> bool:
    for field in ("roles", "departments", "actions", "models", "tools"):
        expected = getattr(conditions, field)
        if expected is not None:
            request_value = request.get(field[:-1] if field.endswith("s") else field)
            values = [value.value if hasattr(value, "value") else value for value in expected]
            if request_value not in values:
                return False

    data_classes = set(request.get("data_classes", []))
    if conditions.data_classes_any:
        expected_any = {value.value for value in conditions.data_classes_any}
        if not data_classes.intersection(expected_any):
            return False
    if conditions.data_classes_all:
        expected_all = {value.value for value in conditions.data_classes_all}
        if not expected_all.issubset(data_classes):
            return False
    if (
        conditions.injection_detected is not None
        and conditions.injection_detected != request.get("injection_detected", False)
    ):
        return False
    window = conditions.time_window
    if window is not None:
        current_time = request.get("time")
        weekday = request.get("weekday")
        if not isinstance(current_time, str) or not isinstance(weekday, int):
            return False
        if window.start <= window.end:
            if not window.start <= current_time <= window.end:
                return False
        elif current_time < window.start and current_time > window.end:
            return False
        if window.weekdays is not None and weekday not in window.weekdays:
            return False
    return True


class PythonEvaluator(PolicyEvaluator):
    """Evaluate validated policy conditions directly without an OPA service."""

    name = "python"

    def __init__(self) -> None:
        self._policy_cache: dict[tuple[str, str], PolicyDocument] = {}

    async def evaluate(
        self, request: dict[str, Any], policy_version: PolicyVersion
    ) -> EvaluatorDecision:
        key = (policy_version.id, policy_version.checksum)
        policy = self._policy_cache.get(key)
        if policy is None:
            policy = _load_policy(policy_version)
            self._policy_cache[key] = policy
        matched = [rule for rule in policy.rules if _conditions_match(rule.match, request)]
        if not matched:
            return EvaluatorDecision(
                effect=DecisionEffect(policy.default_effect.value),
                reason="No policy rule matched; applying the configured default effect.",
                matched_rule_ids=[],
            )
        matched.sort(
            key=lambda rule: (
                -_PRECEDENCE[DecisionEffect(rule.effect.value)],
                -rule.priority,
                rule.id,
            )
        )
        winning_effect = DecisionEffect(matched[0].effect.value)
        winning_priority = max(
            rule.priority for rule in matched if rule.effect.value == winning_effect.value
        )
        winner = min(
            (
                rule
                for rule in matched
                if rule.effect.value == winning_effect.value
                and rule.priority == winning_priority
            ),
            key=lambda rule: rule.id,
        )
        return EvaluatorDecision(
            effect=winning_effect,
            reason=winner.reason,
            matched_rule_ids=sorted(rule.id for rule in matched),
        )


class OpaEvaluator(PolicyEvaluator):
    """Load compiled modules into OPA and evaluate versioned requests via its REST API."""

    name = "opa"

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self.settings = get_settings()
        self.client = client
        self._loaded_key: tuple[str, str] | None = None
        self._module_cache: dict[tuple[str, str], str] = {}
        self._compile_lock = asyncio.Lock()

    async def _with_client(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        if self.client is not None:
            return await self.client.request(method, url, **kwargs)
        async with httpx.AsyncClient(
            timeout=self.settings.pdp_timeout_ms / 1000
        ) as client:
            return await client.request(method, url, **kwargs)

    async def is_reachable(self) -> bool:
        if not self.settings.opa_url:
            return False
        try:
            response = await self._with_client(
                "GET", f"{self.settings.opa_url.rstrip('/')}/health"
            )
            return response.is_success
        except httpx.HTTPError:
            return False

    async def _ensure_compiled(self, policy_version: PolicyVersion) -> None:
        if not self.settings.opa_url:
            raise RuntimeError("OPA_URL is not configured")
        cache_key = (policy_version.id, policy_version.checksum)
        if cache_key == self._loaded_key:
            return
        module = self._module_cache.get(cache_key)
        if module is None:
            actual_checksum = hashlib.sha256(
                policy_version.content.encode("utf-8")
            ).hexdigest()
            if policy_version.checksum and actual_checksum != policy_version.checksum:
                raise ValueError("Policy version checksum does not match its YAML content")
            policy, errors = validate_policy_yaml(policy_version.content)
            if errors or policy is None:
                raise ValueError(f"Invalid active policy: {'; '.join(errors)}")
            module = compile_policy(policy)
            self._module_cache[cache_key] = module
        response = await self._with_client(
            "PUT",
            f"{self.settings.opa_url.rstrip('/')}/v1/policies/novaretail_policy",
            content=module.encode("utf-8"),
            headers={"Content-Type": "text/plain"},
        )
        response.raise_for_status()
        self._loaded_key = cache_key

    async def evaluate(
        self, request: dict[str, Any], policy_version: PolicyVersion
    ) -> EvaluatorDecision:
        async with self._compile_lock:
            await self._ensure_compiled(policy_version)
            response = await self._with_client(
                "POST",
                f"{self.settings.opa_url.rstrip('/')}/v1/data/novaretail/policy/decision",
                json={"input": request},
            )
            response.raise_for_status()
        result = response.json().get("result")
        if not isinstance(result, dict):
            raise ValueError("OPA returned no policy decision")
        try:
            effect = DecisionEffect(result["effect"])
            reason = str(result["reason"])
            matched_rule_ids = [str(rule_id) for rule_id in result["matched_rule_ids"]]
        except (KeyError, TypeError, ValidationError, ValueError) as exc:
            raise ValueError("OPA returned an invalid decision shape") from exc
        return EvaluatorDecision(
            effect=effect,
            reason=reason,
            matched_rule_ids=matched_rule_ids,
        )


class EvaluatorFactory:
    """Select OPA when healthy and the local evaluator when OPA is unavailable."""

    def __init__(
        self,
        opa_evaluator: OpaEvaluator | None = None,
        python_evaluator: PythonEvaluator | None = None,
        health_cache_seconds: float = 5.0,
    ) -> None:
        self.settings = get_settings()
        self.opa = opa_evaluator or OpaEvaluator()
        self.python = python_evaluator or PythonEvaluator()
        self.health_cache_seconds = health_cache_seconds
        self._checked_at = 0.0
        self._opa_reachable = False

    async def get_evaluator(self) -> tuple[PolicyEvaluator, str | None]:
        if not self.settings.opa_url:
            return self.python, None
        now = time.monotonic()
        if now - self._checked_at >= self.health_cache_seconds:
            self._opa_reachable = await self.opa.is_reachable()
            self._checked_at = now
        if self._opa_reachable:
            return self.opa, None
        return self.python, "OPA is unavailable; using the Python evaluator fallback."
