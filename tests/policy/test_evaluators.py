import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import yaml

from backend.app.pdp.compiler import compile_policy, compile_policy_yaml
from backend.app.pdp.evaluator import EvaluatorFactory, OpaEvaluator, PythonEvaluator
from backend.app.policies.schema import validate_policy_yaml

BASELINE = (
    Path(__file__).resolve().parents[2] / "policies" / "novaretail_baseline.yaml"
).read_text(encoding="utf-8")
CASES = yaml.safe_load(
    (Path(__file__).resolve().parent / "cases.yaml").read_text(encoding="utf-8")
)
PYTHON = PythonEvaluator()


def _policy_version():
    import hashlib

    return SimpleNamespace(
        id="baseline-v1",
        version="1.0.0",
        content=BASELINE,
        checksum=hashlib.sha256(BASELINE.encode("utf-8")).hexdigest(),
    )


def _input(overrides: dict[str, object]) -> dict[str, object]:
    request: dict[str, object] = {
        "request_id": "test-request",
        "user_id": "test-user",
        "role": "user",
        "department": "Customer Service",
        "action": "prompt",
        "model": "novaretail-approved",
        "tool": None,
        "data_classes": [],
        "injection_detected": False,
        "time": "12:00",
        "weekday": 2,
    }
    request.update(overrides)
    return request


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_python_evaluator_matches_baseline_fixture(case):
    async def evaluate_case():
        return await PYTHON.evaluate(_input(case["request"]), _policy_version())

    result = asyncio.run(evaluate_case())
    assert result.effect.value == case["expected"]["effect"]
    assert result.matched_rule_ids == case["expected"]["rule_ids"]


def test_compiler_generates_a_complete_package_with_effect_precedence():
    policy, errors = validate_policy_yaml(BASELINE)
    assert not errors and policy is not None

    rego = compile_policy(policy)

    assert rego.startswith("package novaretail.policy")
    assert 'chosen_effect := "DENY" if' in rego
    assert 'not has_effect("DENY")' in rego
    assert "matched_rule_ids := sort(" in rego
    for rule in policy.rules:
        assert f'"id": "{rule.id}"' in rego
    assert compile_policy_yaml(BASELINE) == rego


def test_compiler_supports_unconditional_and_overnight_time_rules():
    source = """metadata:
  name: Time
  description: Time-window compiler test.
default_effect: DENY
rules:
  - id: always
    description: Unconditional rule.
    priority: 1
    effect: ALLOW
    reason: Always applies.
  - id: overnight
    description: Overnight.
    priority: 2
    effect: REDACT
    reason: At night.
    match:
      time_window:
        start: "22:00"
        end: "06:00"
        weekdays: [0, 1]
"""
    rego = compile_policy_yaml(source)

    assert "  true" in rego
    assert 'input.time >= "22:00"' in rego
    assert 'input.time <= "06:00"' in rego
    assert " or " not in rego


@pytest.mark.opa
def test_opa_adapter_loads_module_and_returns_same_fixture_decisions():
    python = PythonEvaluator()
    version = _policy_version()
    expected: dict[str, dict[str, object]] = {}
    inputs: list[dict[str, object]] = []
    for case in CASES:
        request = _input(case["request"])
        inputs.append(request)
        answer = asyncio.run(python.evaluate(request, version))
        expected[json.dumps(request, sort_keys=True)] = {
            "effect": answer.effect.value,
            "reason": answer.reason,
            "matched_rule_ids": answer.matched_rule_ids,
        }

    uploaded: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        if request.method == "PUT":
            uploaded.append(request.content.decode("utf-8"))
            return httpx.Response(200, json={})
        body = json.loads(request.content)
        key = json.dumps(body["input"], sort_keys=True)
        return httpx.Response(200, json={"result": expected[key]})

    async def evaluate_all():
        client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
        evaluator = OpaEvaluator(client=client)
        evaluator.settings.opa_url = "http://opa.test"
        results = []
        try:
            for request in inputs:
                results.append(await evaluator.evaluate(request, version))
        finally:
            await client.aclose()
        return results

    results = asyncio.run(evaluate_all())

    assert len(uploaded) == 1
    assert "package novaretail.policy" in uploaded[0]
    assert len(results) == len(CASES) >= 30
    for case, result in zip(CASES, results, strict=True):
        assert result.effect.value == case["expected"]["effect"]
        assert result.matched_rule_ids == case["expected"]["rule_ids"]


@pytest.mark.parametrize(
    ("reachable", "expected_name", "has_fallback_reason"),
    [(True, "opa", False), (False, "python", True)],
)
def test_factory_selects_opa_when_reachable_and_python_otherwise(
    monkeypatch, reachable, expected_name, has_fallback_reason
):
    class FakeOpa:
        name = "opa"
        settings = SimpleNamespace(opa_url="http://opa.test")

        async def is_reachable(self):
            return reachable

    async def choose():
        factory = EvaluatorFactory(opa_evaluator=FakeOpa())
        monkeypatch.setattr(factory.settings, "opa_url", "http://opa.test")
        return await factory.get_evaluator()

    evaluator, reason = asyncio.run(choose())

    assert evaluator.name == expected_name
    assert bool(reason) is has_fallback_reason
