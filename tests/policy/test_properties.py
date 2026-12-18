import asyncio
import hashlib
from types import SimpleNamespace

from hypothesis import given, settings
from hypothesis import strategies as st

from backend.app.pdp.evaluator import PythonEvaluator

EFFECTS = ("ALLOW", "REDACT", "DENY", "ESCALATE")


def _version(rules: list[dict[str, object]]):
    lines = [
        "metadata:",
        "  name: Hypothesis policy",
        "  description: Property-test policy.",
        "default_effect: ALLOW",
        "rules:",
    ]
    for rule in rules:
        lines.extend(
            [
                f"  - id: {rule['id']}",
                f"    description: Property rule {rule['id']}",
                f"    priority: {rule['priority']}",
                f"    effect: {rule['effect']}",
                "    reason: Property outcome",
                "    match:",
                "      actions: [prompt]",
            ]
        )
        if rule.get("tools"):
            lines.append("      tools: [export_customer_db]")
        if rule.get("department"):
            lines.append(f"      departments: [{rule['department']}]")
    source = "\n".join(lines) + "\n"
    return SimpleNamespace(
        id="property-policy",
        version="1.0.0",
        content=source,
        checksum=hashlib.sha256(source.encode()).hexdigest(),
    )


def _request() -> dict[str, object]:
    return {
        "request_id": "property-request",
        "user_id": "property-user",
        "role": "user",
        "department": "Customer Service",
        "action": "prompt",
        "model": "approved",
        "tool": None,
        "data_classes": [],
        "injection_detected": False,
        "time": "12:00",
        "weekday": 2,
    }


@given(st.lists(st.sampled_from(EFFECTS), min_size=1, max_size=6))
@settings(max_examples=30, deadline=None)
def test_deny_always_beats_other_effects(effect_names):
    first_deny = next(
        (index for index, effect in enumerate(effect_names) if effect == "DENY"),
        None,
    )
    rules = [
        {
            "id": f"rule-{index}",
            "priority": index,
            "effect": effect,
            "department": (
                "Customer Service"
                if effect == "DENY" and index == first_deny
                else f"Finance-{index}"
                if effect == "DENY"
                else f"Marketing-{index}"
            ),
        }
        for index, effect in enumerate(effect_names)
    ]
    if "DENY" not in effect_names:
        rules.append({
            "id": "deny-rule",
            "priority": 100,
            "effect": "DENY",
            "department": "Customer Service",
        })
    result = asyncio.run(PythonEvaluator().evaluate(_request(), _version(rules)))
    assert result.effect.value == "DENY"


@given(st.lists(st.booleans(), min_size=0, max_size=8))
@settings(max_examples=30, deadline=None)
def test_evaluation_is_deterministic(flags):
    rules = [{
        "id": "random-rule",
        "priority": len(flags) % 10,
        "effect": "DENY" if (flags and flags[0]) else "ALLOW",
        "department": "Customer Service",
    }]
    evaluator = PythonEvaluator()
    version = _version(rules)
    first = asyncio.run(evaluator.evaluate(_request(), version))
    second = asyncio.run(evaluator.evaluate(_request(), version))
    assert first == second


@given(st.sampled_from(EFFECTS))
@settings(max_examples=20, deadline=None)
def test_non_matching_rule_does_not_change_outcome(effect):
    matching = [{
        "id": "matching",
        "priority": 10,
        "effect": "REDACT",
    }]
    base = asyncio.run(PythonEvaluator().evaluate(_request(), _version(matching)))
    with_extra = asyncio.run(
        PythonEvaluator().evaluate(
            _request(),
            _version(matching + [{
                "id": "non-matching",
                "priority": 100,
                "effect": effect,
                "tools": True,
            }]),
        )
    )
    assert base.effect == with_extra.effect
