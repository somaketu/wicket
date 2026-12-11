"""Fixtures and helpers shared across tests."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import pytest
import yaml

from core.config import AppConfig


@pytest.fixture()
def raw_config() -> dict:
    data = yaml.safe_load((PROJECT_ROOT / "config" / "config.yaml").read_text())
    return data


@pytest.fixture()
def app_config(raw_config) -> AppConfig:
    return AppConfig.model_validate(raw_config)


def ndjson_stream(chunks: list[dict]) -> bytes:
    import json

    return ("\n".join(json.dumps(c) for c in chunks) + "\n").encode()


def make_generate_chunks(text_parts: list[str], eval_count: int = 10,
                         prompt_count: int = 20) -> list[dict]:
    """Build Ollama /api/generate NDJSON events ending with a stats frame."""
    chunks: list[dict] = []
    for part in text_parts:
        chunks.append({"model": "m", "created_at": "t", "response": part, "done": False})
    chunks.append(
        {
            "model": "m",
            "created_at": "t",
            "response": "",
            "done": True,
            "total_duration": 5_000_000_000,
            "load_duration": 1_000_000_000,
            "prompt_eval_count": prompt_count,
            "prompt_eval_duration": 1_000_000_000,
            "eval_count": eval_count,
            "eval_duration": 2_000_000_000,
        }
    )
    return chunks


def make_chat_chunks(content_parts: list[str], reasoning_parts: list[str] | None = None,
                     eval_count: int = 10) -> list[dict]:
    """Build Ollama /api/chat NDJSON events ending with a stats frame."""
    chunks: list[dict] = []
    for part in content_parts:
        chunks.append({"model": "m", "created_at": "t",
                       "message": {"role": "assistant", "content": part}, "done": False})
    for part in reasoning_parts or []:
        chunks.append({"model": "m", "created_at": "t",
                       "message": {"role": "assistant", "reasoning": part}, "done": False})
    chunks.append(
        {
            "model": "m",
            "created_at": "t",
            "message": {"role": "assistant", "content": ""},
            "done": True,
            "total_duration": 5_000_000_000,
            "eval_count": eval_count,
            "eval_duration": 2_000_000_000,
        }
    )
    return chunks


# ---------------------------------------------------------------------------
# Phase 2 security-layer fixtures
# ---------------------------------------------------------------------------
from wicket_scope import ScopeChecker

from core.config import PROJECT_ROOT
from security.audit import AuditChain
from security.gateway import ApprovalGateway
from security.policy import PolicyConfig, load_policy
from security.schemas import ToolRequest

POLICY_PATH = str(PROJECT_ROOT / "config" / "policy.yaml")


def make_scope() -> ScopeChecker:
    """Lab scope matching config/scope.yaml."""
    return ScopeChecker(
        include_cidrs=["192.168.56.0/24"],
        include_domains=["lab01.example.local"],
        exclude_cidrs=["192.168.56.200/32"],
        exclude_domains=["secrets.example.local"],
        allow_wildcard=False,
    )


def make_request(**overrides) -> ToolRequest:
    base = dict(
        adapter="dnsx",
        target="lab01.example.local",
        args={"type": "A"},
        justification="enumerate A records as first passive step",
        engagement="lab-demo",
    )
    base.update(overrides)
    return ToolRequest(**base)


class FakeClock:
    """Controllable clock for expiry tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture()
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture()
def audit_path(tmp_path) -> str:
    return str(tmp_path / "audit.jsonl")


@pytest.fixture()
def audit(audit_path, clock) -> AuditChain:
    return AuditChain(audit_path, clock=clock)


@pytest.fixture()
def policy() -> PolicyConfig:
    return load_policy(POLICY_PATH)


@pytest.fixture()
def gateway(clock, audit, policy) -> ApprovalGateway:
    return ApprovalGateway(make_scope(), policy, audit, clock=clock)
