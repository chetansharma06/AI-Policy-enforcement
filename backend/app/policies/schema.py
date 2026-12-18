"""Strict, typed policy YAML schema and semantic validation."""

from enum import Enum
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PolicyEffect(str, Enum):
    ALLOW = "ALLOW"
    REDACT = "REDACT"
    DENY = "DENY"
    ESCALATE = "ESCALATE"


class DataClass(str, Enum):
    PII = "PII"
    PAYMENT = "PAYMENT"
    CREDENTIAL = "CREDENTIAL"
    CUSTOMER_DATA = "CUSTOMER_DATA"
    INTERNAL = "INTERNAL"
    PUBLIC = "PUBLIC"


class PolicyRole(str, Enum):
    USER = "user"
    APPROVER = "approver"
    POLICY_ADMIN = "policy_admin"
    AUDITOR = "auditor"


class PolicyAction(str, Enum):
    PROMPT = "prompt"
    TOOL_CALL = "tool_call"
    RESPONSE = "response"


class TimeWindow(StrictModel):
    start: str = Field(pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    end: str = Field(pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    weekdays: list[int] | None = Field(default=None, min_length=1, max_length=7)

    @field_validator("weekdays")
    @classmethod
    def validate_weekdays(cls, weekdays: list[int] | None) -> list[int] | None:
        if weekdays is not None and any(day < 0 or day > 6 for day in weekdays):
            raise ValueError("weekdays must use numbers from 0 (Monday) to 6 (Sunday)")
        if weekdays is not None and len(set(weekdays)) != len(weekdays):
            raise ValueError("weekdays must not contain duplicates")
        return weekdays


class MatchConditions(StrictModel):
    roles: list[PolicyRole] | None = None
    departments: list[str] | None = None
    actions: list[PolicyAction] | None = None
    models: list[str] | None = None
    tools: list[str] | None = None
    data_classes_any: list[DataClass] | None = None
    data_classes_all: list[DataClass] | None = None
    injection_detected: bool | None = None
    time_window: TimeWindow | None = None


class PolicyRule(StrictModel):
    id: str = Field(min_length=1, max_length=100)
    description: str = Field(min_length=1, max_length=500)
    priority: int
    effect: PolicyEffect
    reason: str = Field(min_length=1, max_length=1000)
    match: MatchConditions = Field(default_factory=MatchConditions)
    exceptions_allowed: bool = True
    override_effect: Literal["ALLOW", "REDACT"] | None = None


class PolicyMetadata(StrictModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = Field(min_length=1, max_length=2000)
    version: str | None = Field(default=None, pattern=r"^\d+\.\d+\.\d+$")


class PolicyDocument(StrictModel):
    metadata: PolicyMetadata
    default_effect: PolicyEffect
    rules: list[PolicyRule] = Field(min_length=1)


def _rule_lines(source: str) -> list[int]:
    try:
        root = yaml.compose(source)
    except yaml.YAMLError:
        return []
    if not isinstance(root, yaml.MappingNode):
        return []
    for key, value in root.value:
        if key.value == "rules" and isinstance(value, yaml.SequenceNode):
            return [item.start_mark.line + 1 for item in value.value]
    return []


def parse_policy_yaml(source: str) -> PolicyDocument:
    """Parse and strictly validate policy YAML, retaining line context in errors."""
    try:
        parsed: Any = yaml.safe_load(source)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        location = f"line {mark.line + 1}: " if mark is not None else ""
        raise ValueError(f"{location}Invalid YAML: {exc}") from exc

    try:
        return PolicyDocument.model_validate(parsed)
    except ValidationError as exc:
        lines = _rule_lines(source)
        details: list[str] = []
        for error in exc.errors(include_url=False):
            location = error["loc"]
            rule_index = location[1] if len(location) > 1 and location[0] == "rules" else None
            line = (
                lines[rule_index]
                if isinstance(rule_index, int) and rule_index < len(lines)
                else None
            )
            prefix = f"line {line}: " if line is not None else ""
            field_path = ".".join(str(part) for part in location) or "document"
            details.append(f"{prefix}{field_path}: {error['msg']}")
        raise ValueError("; ".join(details)) from exc


def match_overlaps(left: MatchConditions, right: MatchConditions) -> bool:
    """Return whether two simple rule filters could match the same request."""
    set_fields = (
        "roles",
        "departments",
        "actions",
        "models",
        "tools",
        "data_classes_any",
    )
    for field in set_fields:
        left_values = getattr(left, field)
        right_values = getattr(right, field)
        if left_values is not None and right_values is not None:
            if not set(left_values).intersection(right_values):
                return False
    if (
        left.injection_detected is not None
        and right.injection_detected is not None
        and left.injection_detected != right.injection_detected
    ):
        return False
    if left.time_window and right.time_window and left.time_window != right.time_window:
        return False
    return True


def match_covers(cover: MatchConditions, candidate: MatchConditions) -> bool:
    """Return whether every request matching candidate also matches cover."""
    for field in ("roles", "departments", "actions", "models", "tools"):
        cover_values = getattr(cover, field)
        candidate_values = getattr(candidate, field)
        if cover_values is not None and (
            candidate_values is None
            or not set(candidate_values).issubset(cover_values)
        ):
            return False

    cover_any = cover.data_classes_any
    candidate_any = candidate.data_classes_any
    if cover_any is not None and (
        candidate_any is None or not set(candidate_any).issubset(cover_any)
    ):
        return False

    cover_all = cover.data_classes_all
    candidate_all = candidate.data_classes_all
    if cover_all is not None and (
        candidate_all is None or not set(cover_all).issubset(candidate_all)
    ):
        return False

    if cover.injection_detected is not None and (
        candidate.injection_detected != cover.injection_detected
    ):
        return False
    if cover.time_window is not None and candidate.time_window != cover.time_window:
        return False
    return True


def validate_policy_yaml(source: str) -> tuple[PolicyDocument | None, list[str]]:
    """Validate schema and rule consistency, returning actionable error messages."""
    try:
        policy = parse_policy_yaml(source)
    except ValueError as exc:
        return None, [str(exc)]

    errors: list[str] = []
    seen: set[str] = set()
    lines = _rule_lines(source)
    for index, rule in enumerate(policy.rules):
        line = lines[index] if index < len(lines) else None
        location = f"line {line}: " if line is not None else ""
        if rule.id in seen:
            errors.append(f"{location}rules.{rule.id}: duplicate rule id")
        seen.add(rule.id)

    by_priority: dict[int, list[PolicyRule]] = {}
    for rule in policy.rules:
        by_priority.setdefault(rule.priority, []).append(rule)
    for priority, rules in by_priority.items():
        for index, left in enumerate(rules):
            for right in rules[index + 1 :]:
                if left.effect != right.effect and match_overlaps(left.match, right.match):
                    errors.append(
                        f"rules.{left.id}, rules.{right.id}: conflicting effects at "
                        f"priority {priority}"
                    )

    ordered = sorted(policy.rules, key=lambda rule: rule.priority, reverse=True)
    for index, rule in enumerate(ordered):
        for earlier in ordered[:index]:
            if match_covers(earlier.match, rule.match):
                rule_index = policy.rules.index(rule)
                line = lines[rule_index] if rule_index < len(lines) else None
                location = f"line {line}: " if line is not None else ""
                errors.append(
                    f"{location}rules.{rule.id}: unreachable; covered by higher-priority "
                    f"rule {earlier.id}"
                )
                break
    return policy, errors
