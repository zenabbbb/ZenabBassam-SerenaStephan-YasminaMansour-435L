"""Secure configuration management: secrets and settings from the environment.

Author: Zenab Bassam
"""
import os
from dataclasses import dataclass

MIN_SECRET_LENGTH = 32


class ConfigError(RuntimeError):
    """Raised when required configuration is missing or unsafe."""


def read_secret(name, env):
    """Read a secret from NAME or from the file named by NAME_FILE."""
    path = env.get(f"{name}_FILE")
    if path:
        try:
            with open(path, encoding="utf-8") as handle:
                value = handle.read().strip()
        except OSError as exc:
            raise ConfigError(f"{name}_FILE cannot be read") from exc
    else:
        value = env.get(name, "").strip()
    if not value:
        raise ConfigError(f"{name} is not set")
    if len(value) < MIN_SECRET_LENGTH:
        raise ConfigError(
            f"{name} must be at least {MIN_SECRET_LENGTH} characters")
    return value


def parse_limit(text):
    """Turn '5/60' into (5 requests, 60 seconds)."""
    try:
        count, seconds = (int(part) for part in text.split("/"))
    except ValueError as exc:
        raise ConfigError(f"Invalid rate limit '{text}', use N/SECONDS") from exc
    if count < 1 or seconds < 1:
        raise ConfigError("Rate limit values must be positive")
    return count, seconds


@dataclass(frozen=True)
class Settings:
    """Configuration of one running instance."""

    jwt_secret: str
    service_key: str
    db_path: str
    audit_url: str
    login_limit: tuple
    register_limit: tuple
    optimized: bool
    fault_demo: bool
    environment: str

    def __repr__(self):
        """Never print secret values."""
        return (f"Settings(environment={self.environment!r}, "
                f"db_path={self.db_path!r}, audit_url={self.audit_url!r}, "
                f"login_limit={self.login_limit}, "
                f"register_limit={self.register_limit}, "
                f"optimized={self.optimized}, jwt_secret='***', "
                f"service_key='***')")


def load_settings(env=None):
    """Build Settings from environment variables; fail fast if unsafe."""
    env = os.environ if env is None else env
    import common.db
    return Settings(
        jwt_secret=read_secret("JWT_SECRET", env),
        service_key=read_secret("SERVICE_KEY", env),
        db_path=env.get("DB_PATH") or common.db.DB_PATH,
        audit_url=env.get("AUDIT_URL", "http://127.0.0.1:5003"),
        login_limit=parse_limit(env.get("LOGIN_RATE_LIMIT", "10/60")),
        register_limit=parse_limit(env.get("REGISTER_RATE_LIMIT", "10/60")),
        optimized=env.get("OPTIMIZED", "1") == "1",
        fault_demo=env.get("FAULT_DEMO", "0") == "1",
        environment=env.get("APP_ENV", "development"),
    )
