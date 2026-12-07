"""Configuration loading.

Loads config/settings.yaml and config/detection_rules.yaml, with
environment-variable overrides for connection parameters so credentials
and endpoints never need to be hardcoded or committed.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from .utils.exceptions import ConfigurationError

DEFAULT_CONFIG_DIR = Path(__file__).resolve().parent.parent.parent / "config"


class LDAPSettings(BaseModel):
    port: int = 389
    ldaps_port: int = 636
    use_ssl: bool = False
    timeout_seconds: int = 10
    page_size: int = 500
    auth_method: str = "simple"
    receive_timeout: int = 15


class ScopeSettings(BaseModel):
    authorized_domain: str | None = None
    allow_cross_domain: bool = False


class AnalysisSettings(BaseModel):
    inactive_days_threshold: int = 90
    max_path_length: int = 8
    max_paths_per_target: int = 15


class LoggingSettings(BaseModel):
    level: str = "INFO"
    redact_secrets: bool = True
    log_file: str | None = None


class ReportingSettings(BaseModel):
    default_format: str = "html"
    company_name: str = "Authorized Assessment Client"
    assessor_name: str = "ADPathFinder"


class Settings(BaseModel):
    ldap: LDAPSettings = Field(default_factory=LDAPSettings)
    scope: ScopeSettings = Field(default_factory=ScopeSettings)
    analysis: AnalysisSettings = Field(default_factory=AnalysisSettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)
    reporting: ReportingSettings = Field(default_factory=ReportingSettings)


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def load_settings(config_dir: Path | None = None) -> Settings:
    config_dir = config_dir or DEFAULT_CONFIG_DIR
    raw = _load_yaml(config_dir / "settings.yaml")
    try:
        settings = Settings(**raw)
    except Exception as exc:  # pragma: no cover - defensive
        raise ConfigurationError(f"Invalid settings.yaml: {exc}") from exc

    # Environment overrides for the scope guard, so CI/lab setups can
    # configure it without editing tracked files.
    env_scope = os.environ.get("AD_AUTHORIZED_SCOPE")
    if env_scope:
        settings.scope.authorized_domain = env_scope

    env_log_level = os.environ.get("LOG_LEVEL")
    if env_log_level:
        settings.logging.level = env_log_level

    return settings


def load_detection_rules(config_dir: Path | None = None) -> dict[str, Any]:
    config_dir = config_dir or DEFAULT_CONFIG_DIR
    raw = _load_yaml(config_dir / "detection_rules.yaml")
    return raw.get("rules", {})


class ConnectionParams(BaseModel):
    """Connection parameters resolved from CLI flags + environment.
    Deliberately excludes password — that is handled only in-memory by
    the collector and is never part of a persisted/printable model."""

    domain: str
    server: str
    username: str | None = None
    port: int | None = None
    use_ssl: bool = False
    auth_method: str = "simple"

    def __repr__(self) -> str:  # defensive: never leak via accidental print(obj)
        return f"ConnectionParams(domain={self.domain!r}, server={self.server!r}, username={self.username!r})"
