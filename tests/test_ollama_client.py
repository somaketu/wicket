"""Tests for core.ollama_client against a mocked httpx transport."""

from __future__ import annotations

import json

import httpx
import pytest

from core.ollama_client import (
    AsyncOllamaClient,
    ModelNotFound,
    OllamaProtocolError,
    OllamaUnavailable,
)
from tests.conftest import make_chat_chunks, make_generate_chunks, ndjson_stream


def transport_for(handler) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


@pytest.mark.asyncio
async def test_list_models_parses_registry() -> None:
    payload = {
        "models": [
            {
                "name": "foundation-sec-8b-reasoning:q4_k_m-8k",
                "size": 4_920_000_000,
                "modified_at": "2026-01-28T00:00:00Z",
                "details": {"parameter_size": "8.0B", "quantization_level": "Q4_K_M"},
            },
            {"name": "qwen2.5-coder:7b", "size": 4_000_000_000, "details": {}},
        ]
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/tags"
        return httpx.Response(200, json=payload)

    async with AsyncOllamaClient("http://x", transport=transport_for(handler)) as c:
        models = await c.list_models()
        assert models[0].quantization == "Q4_K_M"
        assert models[1].parameter_size == "?"


@pytest.mark.asyncio
async def test_require_model_raises_when_missing() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"models": []})

    async with AsyncOllamaClient("http://x", transport=transport_for(handler)) as c:
        with pytest.raises(ModelNotFound, match="not in the Ollama registry"):
            await c.require_model("ghost")


@pytest.mark.asyncio
async def test_connect_error_becomes_ollama_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    async with AsyncOllamaClient("http://x", transport=transport_for(handler)) as c:
        with pytest.raises(OllamaUnavailable):
            await c.list_models()


@pytest.mark.asyncio
async def test_generate_stream_collects_text_and_stats() -> None:
    chunks = make_generate_chunks(["Hello", " ", "world"], eval_count=10, prompt_count=20)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/generate"
        body = json.loads(request.content)
        assert body["stream"] is True
        assert body["options"]["num_ctx"] == 8192
        return httpx.Response(200, content=ndjson_stream(chunks))

    async with AsyncOllamaClient("http://x", transport=transport_for(handler)) as c:
        text, stats = await c.generate("m", "hi", options={"num_ctx": 8192})
        assert text == "Hello world"
        assert stats.eval_count == 10
        assert stats.output_tokens_per_s == pytest.approx(5.0)  # 10 tok / 2 s


@pytest.mark.asyncio
async def test_chat_stream_surfaces_reasoning_field() -> None:
    chunks = make_chat_chunks(
        ["Answer."], reasoning_parts=["Step 1: think."], eval_count=4
    )

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/chat"
        return httpx.Response(200, content=ndjson_stream(chunks))

    async with AsyncOllamaClient("http://x", transport=transport_for(handler)) as c:
        content, reasoning, stats = await c.chat("m", [{"role": "user", "content": "q"}])
        assert content == "Answer."
        assert reasoning == "Step 1: think."
        assert stats.eval_count == 4


@pytest.mark.asyncio
async def test_404_raises_model_not_found() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"error": "model not found"})

    async with AsyncOllamaClient("http://x", transport=transport_for(handler)) as c:
        with pytest.raises(ModelNotFound):
            await c.show("ghost")


@pytest.mark.asyncio
async def test_bad_ndjson_raises_protocol_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"{not json\n")

    async with AsyncOllamaClient("http://x", transport=transport_for(handler)) as c:
        with pytest.raises(OllamaProtocolError):
            await c.generate("m", "hi")
