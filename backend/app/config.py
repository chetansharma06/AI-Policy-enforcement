"""Application settings loaded from environment variables or a local .env file."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration for the API and policy decision components."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    database_url: str = "sqlite:///./policy.db"
    jwt_secret: SecretStr
    jwt_expiry_minutes: int = Field(default=60, gt=0)
    opa_url: str | None = None
    pdp_timeout_ms: int = Field(default=2000, gt=0)
    fail_mode: Literal["closed", "open"] = "closed"
    default_effect: Literal["ALLOW", "REDACT", "DENY", "ESCALATE"] = "DENY"
    groq_api_key: SecretStr | None = None
    groq_classifier_enabled: bool = False
    groq_classifier_timeout_ms: int = Field(default=500, gt=0)
    presidio_enabled: bool = True
    model_provider: Literal["mock", "litellm"] = "mock"
    model_registry: str = "mock,external,groq,openai,anthropic,novaretail-approved"
    litellm_api_base: str = "http://localhost:4000/v1"
    litellm_api_key: SecretStr | None = None
    litellm_timeout_ms: int = Field(default=10000, gt=0)
    litellm_retries: int = Field(default=2, ge=0, le=5)
    max_request_body_bytes: int = Field(default=1048576, gt=0)
    rate_limit_per_minute: int = Field(default=60, gt=0)
    rate_limit_burst: int = Field(default=10, gt=0)
    decision_queue_size: int = Field(default=10000, gt=0)
    shadow_queue_size: int = Field(default=10000, gt=0)
    shadow_drift_threshold: float = Field(default=0.02, ge=0, le=1)
    shadow_critical_roles: str = "policy_admin,approver"
    exception_max_duration_hours: int = Field(default=168, gt=0)
    exception_scheduler_interval_seconds: int = Field(default=60, gt=0)
    exception_expiring_soon_hours: int = Field(default=24, gt=0)
    escalation_exception_duration_minutes: int = Field(default=5, gt=0)
    test_clock_enabled: bool = False
    seed_admin_password: SecretStr | None = None
    seed_approver_password: SecretStr | None = None
    seed_auditor_password: SecretStr | None = None
    seed_customer_service_password: SecretStr | None = None
    seed_marketing_password: SecretStr | None = None
    seed_finance_password: SecretStr | None = None

    @field_validator("opa_url", mode="before")
    @classmethod
    def normalize_opa_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        return normalized or None

    @field_validator("fail_mode", mode="before")
    @classmethod
    def normalize_fail_mode(cls, value: str) -> str:
        return value.lower()

    @field_validator("default_effect", mode="before")
    @classmethod
    def normalize_default_effect(cls, value: str) -> str:
        return value.upper()

    @field_validator("model_provider", mode="before")
    @classmethod
    def normalize_model_provider(cls, value: str) -> str:
        return value.lower()

    @property
    def allowed_models(self) -> frozenset[str]:
        """Return configured model names from the comma-separated model registry."""
        return frozenset(model.strip() for model in self.model_registry.split(",") if model.strip())

    @property
    def critical_roles(self) -> frozenset[str]:
        """Return configured roles that must not receive new ALLOW-to-DENY drift."""
        return frozenset(
            role.strip()
            for role in self.shadow_critical_roles.split(",")
            if role.strip()
        )


@lru_cache
def get_settings() -> Settings:
    """Return the process-wide settings instance."""
    return Settings()
