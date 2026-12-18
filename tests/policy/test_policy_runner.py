import subprocess
import sys


def test_policy_test_runner_passes_baseline():
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "backend.app.policies.test",
            "policies/*.yaml",
            "--cases",
            "tests/policy/cases.yaml",
        ],
        cwd=".",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("PASS ")
