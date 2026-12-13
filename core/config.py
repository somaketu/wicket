"""Typed configuration loading for WICKET.

Configuration lives in YAML (config/config.yaml per spec) and is validated
into Pydantic models so that every downstream module works with typed data.
"""

from __future__ import annotations

import logging
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, ValidationError

LOGGER = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "config.yaml"


class Thresholds(BaseModel):
    """Acceptance gates for Phase 1 (see docs/PHASE1.md)."""

    min_output_tokens_per_s: float = Field(gt=0)
    max_ttft_s: float = Field(gt=0)
    max_vram_mb: float = Field(gt=0)


class OllamaConfig(BaseModel):
    """Connection + sampling settings for the local Ollama runtime."""

    host: str = Field(pattern=r"^https?://")
    model: str
    num_ctx: int = Field(gt=0, le=131072)
    request_timeout_s: float = Field(gt=0)
    keep_alive: str
    temperature: float = Field(ge=0.0, le=2.0)
    top_p: float = Field(gt=0.0, le=1.0)
    repeat_penalty: float = Field(default=1.15, ge=0.5, le=2.0)
    evict_on_switch: bool = True
    specialist_models: dict[str, str] = Field(default_factory=dict)

    def model_for(self, specialist: str | None, override: str | None = None) -> str:
        """Resolve effective Ollama model for `specialist`.

        Precedence: explicit CLI override > specialist_models[specialist] > default model.
        """
        if override and override.strip():
            return override.strip()
        if specialist:
            mapped = self.specialist_models.get(specialist, "").strip()
            if mapped:
                return mapped
        return self.model


class BenchmarkConfig(BaseModel):
    """Inference benchmark parameters and pass/fail thresholds."""

    runs: int = Field(ge=1, le=50)
    prompt: str
    max_tokens: int = Field(gt=0)
    thresholds: Thresholds


class DoctorConfig(BaseModel):
    """Environment verification settings."""

    min_python_minor: int = Field(ge=8)
    nvidia_smi_paths: list[str]


class LoggingConfig(BaseModel):
    level: str = Field(pattern=r"^(DEBUG|INFO|WARNING|ERROR|CRITICAL)$")
    file: str


class AppConfig(BaseModel):
    """Root configuration object."""

    ollama: OllamaConfig
    benchmark: BenchmarkConfig
    doctor: DoctorConfig
    logging: LoggingConfig


class ConfigError(Exception):
    """Raised when configuration is missing or invalid."""


def _coerce(raw: dict[str, Any]) -> dict[str, Any]:
    """Allow env-friendly overrides without magic: explicit only, no secrets."""
    data = dict(raw)
    # Host may be overridden via REDTEAM_OLLAMA_HOST (host only, no credentials).
    import os

    host_override = os.environ.get("REDTEAM_OLLAMA_HOST")
    if host_override:
        data.setdefault("ollama", {})["host"] = host_override
    return data


def load_config(path: str | Path | None = None) -> AppConfig:
    """Load and validate configuration from YAML.

    Raises ConfigError with a precise message when the file is missing,
    unreadable, or fails schema validation.
    """
    cfg_path = Path(path) if path else DEFAULT_CONFIG_PATH
    if not cfg_path.is_file():
        raise ConfigError(f"Configuration file not found: {cfg_path}")
    try:
        raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {cfg_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"Configuration root must be a mapping, got {type(raw).__name__}")
    try:
        return AppConfig.model_validate(_coerce(raw))
    except ValidationError as exc:
        lines = [f"  {'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()]
        raise ConfigError("Configuration validation failed:\n" + "\n".join(lines)) from exc


@lru_cache(maxsize=4)
def load_config_cached(path: str | None = None) -> AppConfig:
    """Cached variant for long-running processes."""
    return load_config(path)


def setup_logging(cfg: LoggingConfig) -> None:
    """Configure root logging: console (concise) + rotating detail file."""
    log_path = PROJECT_ROOT / cfg.file
    log_path.parent.mkdir(parents=True, exist_ok=True)
    fmt = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    try:
        from logging.handlers import RotatingFileHandler

        handlers.append(RotatingFileHandler(log_path, maxBytes=5_000_000, backupCount=3))
    except OSError as exc:  # e.g. read-only filesystem; console logging still works
        LOGGER.warning("File logging disabled (%s)", exc)
    logging.basicConfig(
        level=getattr(logging, cfg.level), format=fmt, handlers=handlers, force=True
    )
