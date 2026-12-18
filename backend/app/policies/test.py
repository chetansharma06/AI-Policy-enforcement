"""CI policy test runner."""

from __future__ import annotations

import argparse
import asyncio
import glob
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import yaml

os.environ.setdefault("JWT_SECRET", "test-only-signing-key-that-is-at-least-32-bytes")

from backend.app.pdp.evaluator import PythonEvaluator
from backend.app.policies.schema import validate_policy_yaml


def _version(source: str, index: int) -> SimpleNamespace:
    import hashlib

    return SimpleNamespace(
        id=f"policy-{index}",
        version=f"1.0.{index}",
        content=source,
        checksum=hashlib.sha256(source.encode("utf-8")).hexdigest(),
    )


def _input(request: dict[str, Any]) -> dict[str, Any]:
    return {
        "request_id": "policy-test-runner",
        "user_id": "policy-test-user",
        "role": "user",
        "department": "Customer Service",
        "action": "prompt",
        "model": "novaretail-approved",
        "tool": None,
        "data_classes": [],
        "injection_detected": False,
        "time": "12:00",
        "weekday": 2,
        **request,
    }


def run(policy_paths: list[str], cases_path: str) -> int:
    cases = yaml.safe_load(Path(cases_path).read_text(encoding="utf-8"))
    if not isinstance(cases, list):
        raise SystemExit("Cases file must contain a YAML list.")
    failures: list[str] = []
    evaluator = PythonEvaluator()

    async def evaluate() -> None:
        for index, pattern in enumerate(policy_paths):
            for policy_path in sorted(glob.glob(pattern)):
                source = Path(policy_path).read_text(encoding="utf-8")
                policy, errors = validate_policy_yaml(source)
                if errors or policy is None:
                    failures.append(f"{policy_path}: {'; '.join(errors)}")
                    continue
                version = _version(source, index)
                for case in cases:
                    try:
                        result = await evaluator.evaluate(_input(case["request"]), version)
                        expected = case["expected"]
                        effect_ok = result.effect.value == expected["effect"]
                        rules_ok = result.matched_rule_ids == expected["rule_ids"]
                        if not effect_ok or not rules_ok:
                            failures.append(
                                f"{policy_path} / {case['name']}: "
                                f"got {result.effect.value} {result.matched_rule_ids}, "
                                f"expected {expected['effect']} {expected['rule_ids']}"
                            )
                    except Exception as exc:
                        failures.append(f"{policy_path} / {case['name']}: {exc}")

    asyncio.run(evaluate())
    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print(f"PASS {len(policy_paths)} policy pattern(s), {len(cases)} cases")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Run policy fixture cases before publishing")
    parser.add_argument("policies", nargs="+", help="Policy YAML paths or glob patterns")
    parser.add_argument("--cases", required=True, help="YAML cases file")
    args = parser.parse_args()
    raise SystemExit(run(args.policies, args.cases))


if __name__ == "__main__":
    main()
