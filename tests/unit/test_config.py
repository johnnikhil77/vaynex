"""Settings validation: the production secret guard and environment parsing."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from apps.api.core.config import INSECURE_DEFAULT_SECRET, Settings


def make(**overrides: object) -> Settings:
    # _env_file=None: never read a developer's local .env during tests.
    return Settings(_env_file=None, **overrides)  # type: ignore[call-arg]


@pytest.mark.parametrize("secret", [INSECURE_DEFAULT_SECRET, "x" * 31])
def test_production_rejects_default_or_short_jwt_secret(secret: str) -> None:
    with pytest.raises(ValidationError, match="JWT_SECRET_KEY"):
        make(ENVIRONMENT="production", JWT_SECRET_KEY=secret)


def test_production_accepts_strong_secret() -> None:
    settings = make(ENVIRONMENT="production", JWT_SECRET_KEY="s" * 32)
    assert settings.jwt_secret == "s" * 32


@pytest.mark.parametrize("environment", ["development", "test", "staging"])
def test_non_production_allows_default_secret(environment: str) -> None:
    assert make(ENVIRONMENT=environment).jwt_secret == INSECURE_DEFAULT_SECRET


def test_secret_is_not_exposed_in_repr() -> None:
    settings = make(JWT_SECRET_KEY="super-secret-value-for-repr-check", OPENAI_API_KEY="sk-test-not-real")
    text = repr(settings)
    assert "super-secret-value-for-repr-check" not in text
    assert "sk-test-not-real" not in text


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ('["http://a.test", "http://b.test"]', ["http://a.test", "http://b.test"]),
        ("http://a.test, http://b.test", ["http://a.test", "http://b.test"]),
        ("", []),
    ],
)
def test_cors_origins_accept_json_list_or_comma_string(raw: str, expected: list[str]) -> None:
    assert make(CORS_ALLOWED_ORIGINS=raw).CORS_ALLOWED_ORIGINS == expected


@pytest.mark.parametrize("key", [None, "", "   "])
def test_blank_openai_key_means_no_key(key: str | None) -> None:
    assert make(OPENAI_API_KEY=key).openai_api_key is None
