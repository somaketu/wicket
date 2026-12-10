"""Tests for core.model_interface: reasoning split, JSON extraction, verify,
and the structured-output retry contract."""

from __future__ import annotations

import json

import httpx
import pytest
from pydantic import BaseModel, Field

from core.model_interface import (
    ModelInterface,
    extract_json_object,
    split_reasoning,
)
from core.ollama_client import AsyncOllamaClient, ModelNotFound, OllamaError
from tests.conftest import make_chat_chunks, ndjson_stream

# ---------------------------------------------------------------------- #
# Reasoning split
# ---------------------------------------------------------------------- #

def test_split_reasoning_no_tags() -> None:
    assert split_reasoning("plain answer") == ("plain answer", "")


def test_split_reasoning_with_tags() -> None:
    text = "<think>check scope first</think>The host is in scope."
    answer, trace = split_reasoning(text)
    assert answer == "The host is in scope."
    assert trace == "check scope first"


def test_split_reasoning_multiline_tags() -> None:
    text = "<think>\nline1\nline2\n</think>\nFinal answer."
    answer, trace = split_reasoning(text)
    assert answer == "Final answer."
    assert "line1" in trace and "line2" in trace


# ---------------------------------------------------------------------- #
# JSON extraction
# ---------------------------------------------------------------------- #

def test_extract_json_plain() -> None:
    assert extract_json_object('{"a": 1}') == '{"a": 1}'


def test_extract_json_in_code_fence() -> None:
    text = "```json\n{\"a\": 1}\n```"
    assert extract_json_object(text) == '{"a": 1}'


def test_extract_json_with_surrounding_prose() -> None:
    text = 'Sure! Here it is: {"a": {"b": "c{d}e"}} hope that helps'
    assert extract_json_object(text) == '{"a": {"b": "c{d}e"}}'


def test_extract_json_braces_inside_strings() -> None:
    text = '{"s": "not } a brace", "t": "quote \\" nested"}'
    assert json.loads(extract_json_object(text))["s"] == "not } a brace"


def test_extract_json_unbalanced_raises() -> None:
    with pytest.raises(ValueError, match="Unbalanced"):
        extract_json_object('{"a": 1')


def test_extract_json_no_object_raises() -> None:
    with pytest.raises(ValueError, match="No JSON object"):
        extract_json_object("just prose")


# ---------------------------------------------------------------------- #
# verify_model against mocked /api/tags + /api/show
# ---------------------------------------------------------------------- #

def mock_model_runtime(handler):
    return AsyncOllamaClient("http://x", transport=httpx.MockTransport(handler))


@pytest.mark.asyncio
async def test_verify_model_success(app_config) -> None:
    tags = {
        "models": [
            {"name": app_config.ollama.model, "size": 4_920_000_000,
             "details": {"parameter_size": "8.0B", "quantization_level": "Q4_K_M"}}
        ]
    }
    show = {
        "capabilities": ["completion"],
        "model_info": {
            "general.architecture": "llama",
            "llama.context_length": 32768,
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json=tags)
        if request.url.path == "/api/show":
            return httpx.Response(200, json=show)
        return httpx.Response(404)

    async with mock_model_runtime(handler) as client:
        iface = ModelInterface(client, app_config.ollama)
        v = await iface.verify_model()
        assert v.quantization == "Q4_K_M"
        assert v.context_length == 32768
        assert "foundation-sec-8b-reasoning" in v.summary()


@pytest.mark.asyncio
async def test_verify_model_missing(app_config) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"models": []})

    async with mock_model_runtime(handler) as client:
        iface = ModelInterface(client, app_config.ollama)
        with pytest.raises(ModelNotFound):
            await iface.verify_model()


# ---------------------------------------------------------------------- #
# structured(): JSON round-trip + retry behaviour
# ---------------------------------------------------------------------- #

class Proposal(BaseModel):
    tool: str
    target: str
    risk: str = Field(pattern=r"^(low|medium|high)$")


async def run_structured(chunks_per_attempt: list[list[dict]], app_config):
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Request | httpx.Response:
        if request.url.path == "/api/chat":
            idx = min(calls["n"], len(chunks_per_attempt) - 1)
            calls["n"] += 1
            return httpx.Response(200, content=ndjson_stream(chunks_per_attempt[idx]))
        return httpx.Response(404)

    async with mock_model_runtime(handler) as client:
        iface = ModelInterface(client, app_config.ollama)
        result = await iface.structured("propose a task", Proposal)
        return result, calls["n"]


@pytest.mark.asyncio
async def test_structured_valid_json_first_try(app_config) -> None:
    good = make_chat_chunks([json.dumps({"tool": "dnsx", "target": "lab01", "risk": "low"})])
    result, calls = await run_structured([good], app_config)
    assert result.tool == "dnsx" and result.risk == "low"
    assert calls == 1


@pytest.mark.asyncio
async def test_structured_retries_then_succeeds(app_config) -> None:
    bad = make_chat_chunks(["I think dnsx makes sense (not JSON)"])
    good = make_chat_chunks(
        [f"```json\n{json.dumps({'tool': 'subfinder', 'target': 'lab01', 'risk': 'medium'})}\n```"]
    )
    result, calls = await run_structured([bad, good], app_config)
    assert result.tool == "subfinder"
    assert calls == 2


@pytest.mark.asyncio
async def test_structured_fails_after_retries(app_config) -> None:
    bad = make_chat_chunks(["no json here"])
    with pytest.raises(OllamaError, match="valid JSON"):
        await run_structured([bad, bad], app_config)


def test_split_reasoning_with_markdown_sections() -> None:
    text = (
        "# Technical Analysis & Reasoning\n"
        "Evaluate SMBv1 exposure.\n\n"
        "# Final Response\n"
        "SMBv1 allows unauthenticated RCE."
    )
    answer, trace = split_reasoning(text)
    assert answer == "SMBv1 allows unauthenticated RCE."
    assert trace == "Evaluate SMBv1 exposure."


def test_default_options_includes_repeat_penalty(app_config) -> None:
    client = AsyncOllamaClient("http://x")
    iface = ModelInterface(client, app_config.ollama)
    opts = iface.default_options()
    assert opts["repeat_penalty"] == app_config.ollama.repeat_penalty
