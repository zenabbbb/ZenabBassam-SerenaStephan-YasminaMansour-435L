"""Settings and secrets from the environment, checked at startup.

Author: Yasmina Mansour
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


@dataclass(frozen=True)
class Settings:
    """Configuration of one running instance."""

    jwt_secret: str
    service_key: str
    db_path: str
    users_url: str
    audit_url: str
    optimized: bool = True
    fault_demo: bool = False
    environment: str = "development"

    def __repr__(self):
        """Never print secret values."""
        return (f"Settings(environment={self.environment!r}, "
                f"db_path={self.db_path!r}, users_url={self.users_url!r}, "
                f"audit_url={self.audit_url!r}, "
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
        users_url=env.get("USERS_URL", "http://127.0.0.1:5001"),
        audit_url=env.get("AUDIT_URL", "http://127.0.0.1:5003"),
        optimized=env.get("OPTIMIZED", "1") == "1",
        fault_demo=env.get("FAULT_DEMO", "0") == "1",
        environment=env.get("APP_ENV", "development"),
    )
