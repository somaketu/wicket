"""Tests for per-specialist model routing and VRAM eviction on model switch."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx

from app.cli import build_parser, main
from core.config import OllamaConfig, load_config
from core.model_interface import ModelInterface
from core.ollama_client import AsyncOllamaClient
from security.audit import AuditChain
from storage.db import WicketStore


def test_ollama_config_model_for_precedence():
    """Precedence: CLI --model override > specialist_models[role] > default model."""
    cfg = OllamaConfig(
        host="http://127.0.0.1:11434",
        model="qwen2.5-coder:7b",
        num_ctx=8192,
        request_timeout_s=60.0,
        keep_alive="30m",
        temperature=0.3,
        top_p=0.9,
        specialist_models={
            "recon": "qwen2.5-coder:7b",
            "analyst": "foundation-sec-8b-reasoning",
        },
    )
    assert cfg.model_for("recon") == "qwen2.5-coder:7b"
    assert cfg.model_for("analyst") == "foundation-sec-8b-reasoning"
    assert cfg.model_for("unknown_role") == "qwen2.5-coder:7b"
    assert cfg.model_for("analyst", override="deephat-v1-7b:q4_k_m") == "deephat-v1-7b:q4_k_m"


def test_default_repo_config_routes_analyst_and_control_plane():
    """config/config.yaml routes control-plane to qwen2.5-coder and analyst to foundation-sec."""
    cfg = load_config()
    assert cfg.ollama.evict_on_switch is True
    assert cfg.ollama.model_for("recon") == "qwen2.5-coder:7b"
    assert cfg.ollama.model_for("webscan") == "qwen2.5-coder:7b"
    assert cfg.ollama.model_for("analyst") == "foundation-sec-8b-reasoning:q4_k_m-8k"


def test_evict_other_models_unloads_non_target_vram_models():
    """evict_other_models queries /api/ps and sends keep_alive=0 only for non-target models."""
    unloaded: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/ps":
            return httpx.Response(
                200,
                json={
                    "models": [
                        {"name": "qwen2.5-coder:7b"},
                        {"name": "foundation-sec-8b-reasoning:latest"},
                    ]
                },
            )
        if request.url.path == "/api/generate":
            body = json.loads(request.content.decode("utf-8"))
            if body.get("keep_alive") == 0:
                unloaded.append(body["model"])
            return httpx.Response(200, json={"response": "", "done": True})
        return httpx.Response(404)

    async def _exercise():
        transport = httpx.MockTransport(handler)
        async with AsyncOllamaClient("http://127.0.0.1:11434", transport=transport) as client:
            evicted = await client.evict_other_models("foundation-sec-8b-reasoning")
            iface = ModelInterface(client, load_config().ollama).for_model("deephat-v1-7b:q4_k_m")
            return evicted, iface.model_name

    evicted, bound_model = asyncio.run(_exercise())
    assert evicted == ["qwen2.5-coder:7b"]
    assert unloaded == ["qwen2.5-coder:7b"]
    assert bound_model == "deephat-v1-7b:q4_k_m"


def test_cli_parsers_accept_model_override_on_run_and_analyze(tmp_path: Path):
    """CLI accepts --model on both `run` and `analyze` and honors routed model selection."""
    parser = build_parser()
    run_args = parser.parse_args(
        ["run", "--specialist", "recon", "--goal", "scan", "--model", "qwen2.5-coder:7b"]
    )
    assert run_args.model == "qwen2.5-coder:7b"

    analyze_args = parser.parse_args(
        ["analyze", "--engagement", "demo", "--model", "deephat-v1-7b:q4_k_m"]
    )
    assert analyze_args.model == "deephat-v1-7b:q4_k_m"

    # End-to-end empty-engagement CLI run records the routed model in AuditChain
    audit_path = tmp_path / "audit.jsonl"
    db_path = tmp_path / "wicket.db"
    AuditChain(audit_path)
    WicketStore(db_path).close()

    rc = main(
        [
            "analyze",
            "--engagement",
            "empty-demo",
            "--audit",
            str(audit_path),
            "--db",
            str(db_path),
            "--model",
            "deephat-v1-7b:q4_k_m",
        ]
    )
    assert rc == 0
    last_event = json.loads(audit_path.read_text(encoding="utf-8").splitlines()[-1])["event"]
    assert last_event["type"] == "analysis_completed"
    assert last_event["model"] == "deephat-v1-7b:q4_k_m"
    assert last_event["execution_authority"] == "none"
