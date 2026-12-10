"""Tests for core.config: valid load, overrides, and precise failure modes."""

from __future__ import annotations

import textwrap

import pytest

from core.config import AppConfig, ConfigError, load_config


def test_loads_project_config(app_config: AppConfig) -> None:
    assert app_config.ollama.host.startswith("http")
    assert app_config.ollama.num_ctx == 8192
    assert app_config.benchmark.runs >= 1
    assert app_config.benchmark.thresholds.min_output_tokens_per_s > 0


def test_missing_file_raises(tmp_path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.yaml")


def test_invalid_yaml_raises(tmp_path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("ollama: [unclosed", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid YAML"):
        load_config(bad)


def test_schema_error_names_the_field(tmp_path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        textwrap.dedent(
            """
            ollama:
              host: "not-a-url"        # violates ^https?://
              model: "m"
              num_ctx: 8192
              request_timeout_s: 10
              keep_alive: "5m"
              temperature: 0.3
              top_p: 0.9
            benchmark:
              runs: 1
              prompt: "p"
              max_tokens: 10
              thresholds:
                min_output_tokens_per_s: 1
                max_ttft_s: 1
                max_vram_mb: 1
            doctor:
              min_python_minor: 10
              nvidia_smi_paths: []
            logging:
              level: "INFO"
              file: "logs/x.log"
            """
        ),
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match=r"ollama\.host"):
        load_config(bad)


def test_env_host_override(app_config, monkeypatch) -> None:
    monkeypatch.setenv("REDTEAM_OLLAMA_HOST", "http://172.20.0.1:11434")
    import core.config as cc

    cfg = cc.load_config()  # default path
    assert cfg.ollama.host == "http://172.20.0.1:11434"
