"""Compile validated policy YAML to an OPA-compatible Rego package."""

import json

from backend.app.policies.schema import (
    MatchConditions,
    PolicyDocument,
    PolicyRule,
    validate_policy_yaml,
)

_EFFECT_PRECEDENCE = {
    "DENY": 4,
    "ESCALATE": 3,
    "REDACT": 2,
    "ALLOW": 1,
}


class PolicyCompileError(ValueError):
    """Raised when source policy YAML cannot be compiled."""


def _literal(value: object) -> str:
    return json.dumps(value, ensure_ascii=True)


def _match_bodies(match: MatchConditions) -> list[list[str]]:
    conditions: list[str] = []
    for field in ("roles", "departments", "actions", "models", "tools"):
        values = getattr(match, field)
        if values is not None:
            serialized = [value.value if hasattr(value, "value") else value for value in values]
            conditions.append(
                f"input.{field[:-1] if field.endswith('s') else field} "
                f"in {_literal(serialized)}"
            )

    if match.data_classes_any:
        classes = [item.value for item in match.data_classes_any]
        conditions.append(f"input.data_classes[_] in {_literal(classes)}")
    if match.data_classes_all:
        for data_class in match.data_classes_all:
            conditions.append(f"input.data_classes[_] == {_literal(data_class.value)}")
    if match.injection_detected is not None:
        conditions.append(f"input.injection_detected == {_literal(match.injection_detected)}")
    alternatives: list[list[str]] = [conditions]
    if match.time_window:
        start = _literal(match.time_window.start)
        end = _literal(match.time_window.end)
        if match.time_window.start <= match.time_window.end:
            conditions.append(f"input.time >= {start}")
            conditions.append(f"input.time <= {end}")
        else:
            alternatives = [
                [*conditions, f"input.time >= {start}"],
                [*conditions, f"input.time <= {end}"],
            ]
        if match.time_window.weekdays:
            weekday_condition = (
                f"input.weekday in {_literal(match.time_window.weekdays)}"
            )
            for alternative in alternatives:
                alternative.append(weekday_condition)
    return alternatives


def _rule_data(rule: PolicyRule) -> dict[str, object]:
    return {
        "id": rule.id,
        "priority": rule.priority,
        "effect": rule.effect.value,
        "reason": rule.reason,
    }


def compile_policy(policy: PolicyDocument) -> str:
    """Compile a parsed policy to a deterministic Rego module."""
    lines = [
        "package novaretail.policy",
        "",
        "import rego.v1",
        "",
        "default decision := {",
        f'  "effect": {_literal(policy.default_effect.value)},',
        '  "reason": "No policy rule matched; applying the configured default effect.",',
        '  "matched_rule_ids": []',
        "}",
        "",
    ]

    for index, rule in enumerate(policy.rules):
        predicate = f"rule_{index}"
        matches = f"matches_{index}"
        for body in _match_bodies(rule.match):
            lines.append(f"{predicate} if {{")
            lines.extend(f"  {condition}" for condition in body)
            if not body:
                lines.append("  true")
            lines.append("}")
        lines.append(
            f"{matches} := [{_literal(_rule_data(rule))} | {predicate}]"
        )
        lines.append("")

    match_arrays = " ++ ".join(f"matches_{index}" for index in range(len(policy.rules)))
    lines.extend(
        [
            f"matching_rules := {match_arrays}",
            "",
            "has_effect(effect) if {",
            "  matching_rules[_].effect == effect",
            "}",
            "",
        ]
    )
    for effect in ("DENY", "ESCALATE", "REDACT", "ALLOW"):
        guards = []
        for stronger in ("DENY", "ESCALATE", "REDACT", "ALLOW"):
            if _EFFECT_PRECEDENCE[stronger] > _EFFECT_PRECEDENCE[effect]:
                guards.append(f"not has_effect({_literal(stronger)})")
        guards.append(f"has_effect({_literal(effect)})")
        lines.append(f"chosen_effect := {_literal(effect)} if {{")
        lines.extend(f"  {guard}" for guard in guards)
        lines.extend(["}", ""])
    lines.extend(
        [
            "winning_priority := max([r.priority | r := matching_rules[_]; "
            "r.effect == chosen_effect])",
            "winner_ids := sort([r.id | r := matching_rules[_]; "
            "r.effect == chosen_effect; r.priority == winning_priority])",
            "winning_reasons := [r.reason | r := matching_rules[_]; "
            "r.id == winner_ids[0]]",
            "matched_rule_ids := sort([r.id | r := matching_rules[_]])",
            "",
            "decision := {",
            '  "effect": chosen_effect,',
            '  "reason": winning_reasons[0],',
            '  "matched_rule_ids": matched_rule_ids',
            "} if {",
            "  count(matching_rules) > 0",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def compile_policy_yaml(source: str) -> str:
    """Validate YAML and return compiled Rego, preserving validation details."""
    policy, errors = validate_policy_yaml(source)
    if errors or policy is None:
        raise PolicyCompileError("; ".join(errors))
    return compile_policy(policy)
