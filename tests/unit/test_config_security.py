from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from backend.app.config import Settings
from backend.app.security import assert_not_author, hash_password, require_role, verify_password


def test_settings_load_and_normalize_values():
    settings = Settings(
        _env_file=None,
        JWT_SECRET="unit-test-secret",
        FAIL_MODE="OPEN",
        DEFAULT_EFFECT="redact",
        MODEL_PROVIDER="LITELLM",
        OPA_URL="  ",
    )

    assert settings.fail_mode == "open"
    assert settings.default_effect == "REDACT"
    assert settings.model_provider == "litellm"
    assert settings.opa_url is None


def test_password_hashing_verifies_only_matching_password():
    password_hash = hash_password("correct horse battery staple")

    assert password_hash != "correct horse battery staple"
    assert verify_password("correct horse battery staple", password_hash)
    assert not verify_password("wrong password", password_hash)


def test_require_role_rejects_wrong_role():
    dependency = require_role("policy_admin")

    assert dependency(SimpleNamespace(role="policy_admin")) is not None
    with pytest.raises(HTTPException) as error:
        dependency(SimpleNamespace(role="user"))
    assert error.value.status_code == 403


def test_author_cannot_approve_own_work():
    with pytest.raises(HTTPException) as error:
        assert_not_author("same-user", "same-user")

    assert error.value.status_code == 403
