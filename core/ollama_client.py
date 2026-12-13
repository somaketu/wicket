"""Ollama REST client (async, httpx-based).

Thin, explicit client over the Ollama REST API (127.0.0.1:11434 by default).
No SDK dependency: the surface used is small (tags, show, generate, chat) and
the REST contract is stable and documented by Ollama.

Design notes:
- Streaming (NDJSON) is the default for generate/chat so we can measure
  time-to-first-token and stream progress.
- A custom httpx transport can be injected for tests (MockTransport).
- All errors are translated into typed exceptions; callers never see raw
  httpx errors.
- Tool output / model output is treated as untrusted data everywhere upstream;
  this client only handles transport.
"""

from __future__ import annotations

import contextlib
import json
import logging
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx

LOGGER = logging.getLogger(__name__)


class OllamaError(Exception):
    """Base error for all Ollama client failures."""


class OllamaUnavailable(OllamaError):
    """Ollama server not reachable (not running, wrong host/port)."""


class ModelNotFound(OllamaError):
    """Requested model is not present in the local Ollama registry."""


class OllamaProtocolError(OllamaError):
    """Server responded with an unexpected/invalid payload."""


@dataclass(frozen=True)
class ModelInfo:
    """Summary of a model present in the local Ollama registry."""

    name: str
    size_bytes: int
    parameter_size: str
    quantization: str
    modified_at: str


@dataclass(frozen=True)
class GenerationStats:
    """Token accounting returned by Ollama for a generation call."""

    prompt_eval_count: int = 0
    prompt_eval_duration_ns: int = 0
    eval_count: int = 0
    eval_duration_ns: int = 0
    total_duration_ns: int = 0
    load_duration_ns: int = 0

    @property
    def output_tokens_per_s(self) -> float:
        if self.eval_duration_ns <= 0:
            return 0.0
        return self.eval_count / (self.eval_duration_ns / 1e9)

    @property
    def prompt_tokens_per_s(self) -> float:
        if self.prompt_eval_duration_ns <= 0:
            return 0.0
        return self.prompt_eval_count / (self.prompt_eval_duration_ns / 1e9)


@dataclass
class StreamEvent:
    """One NDJSON chunk from a streaming generate/chat response."""

    content_delta: str = ""
    reasoning_delta: str = ""
    done: bool = False
    stats: GenerationStats | None = None
    raw: dict[str, Any] = field(default_factory=dict)


class AsyncOllamaClient:
    """Async client for the Ollama REST API.

    Args:
        host: Base URL, e.g. ``http://127.0.0.1:11434``.
        timeout: Per-request timeout in seconds (generation can be slow).
        transport: Optional httpx transport (injection point for tests).
    """

    def __init__(
        self,
        host: str,
        timeout: float = 600.0,
        transport: httpx.AsyncBaseTransport | None = None,
        keep_alive: str = "30m",
    ) -> None:
        self._base = host.rstrip("/")
        self._timeout = timeout
        self._keep_alive = keep_alive
        self._client: httpx.AsyncClient | None = None
        self._transport = transport

    async def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self._base,
                timeout=httpx.Timeout(self._timeout, connect=10.0),
                transport=self._transport,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> AsyncOllamaClient:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    # ------------------------------------------------------------------ #
    # Low-level request handling
    # ------------------------------------------------------------------ #

    async def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        client = await self._http()
        try:
            resp = await client.request(method, path, **kwargs)
        except httpx.ConnectError as exc:
            raise OllamaUnavailable(
                f"Cannot connect to Ollama at {self._base} ({exc}). "
                "Is the server running? Check `systemctl status ollama` or `ollama serve`."
            ) from exc
        except httpx.TimeoutException as exc:
            raise OllamaError(f"Request to {path} timed out after {self._timeout}s") from exc
        if resp.status_code == httpx.codes.NOT_FOUND:
            detail = ""
            with contextlib.suppress(Exception):
                detail = str(resp.json().get("error", ""))
            raise ModelNotFound(f"404 on {path}: {detail or 'not found'}")
        if resp.status_code >= httpx.codes.BAD_REQUEST:
            raise OllamaError(f"{method} {path} failed: HTTP {resp.status_code}: {resp.text[:500]}")
        if not resp.content:
            return None
        try:
            return resp.json()
        except json.JSONDecodeError as exc:
            raise OllamaProtocolError(f"Invalid JSON from {path}") from exc

    # ------------------------------------------------------------------ #
    # Registry operations
    # ------------------------------------------------------------------ #

    async def list_models(self) -> list[ModelInfo]:
        """Return models available locally (`GET /api/tags`)."""
        data = await self._request("GET", "/api/tags")
        if not isinstance(data, dict) or "models" not in data:
            raise OllamaProtocolError("Unexpected /api/tags payload")
        models: list[ModelInfo] = []
        for entry in data["models"]:
            details = entry.get("details", {}) or {}
            models.append(
                ModelInfo(
                    name=str(entry.get("name", "")),
                    size_bytes=int(entry.get("size", 0)),
                    parameter_size=str(details.get("parameter_size", "?")),
                    quantization=str(details.get("quantization_level", "?")),
                    modified_at=str(entry.get("modified_at", "")),
                )
            )
        return models

    async def require_model(self, model: str) -> ModelInfo:
        """Return info for `model` or raise ModelNotFound."""
        models = await self.list_models()
        for info in models:
            if info.name == model or info.name.split(":")[0] == model:
                return info
        available = ", ".join(m.name for m in models) or "<none>"
        raise ModelNotFound(
            f"Model '{model}' is not in the Ollama registry. Available: {available}. "
            "Import it with scripts/import_model.sh (docs/PHASE1.md)."
        )

    async def show(self, model: str) -> dict[str, Any]:
        """Full model metadata (`POST /api/show`)."""
        return await self._request("POST", "/api/show", json={"model": model})

    async def running_models(self) -> list[str]:
        """Return names of models currently loaded in Ollama VRAM (`GET /api/ps`)."""
        data = await self._request("GET", "/api/ps")
        if not isinstance(data, dict) or "models" not in data:
            return []
        return [
            str(entry["name"])
            for entry in (data.get("models") or [])
            if isinstance(entry, dict) and entry.get("name")
        ]

    async def unload_model(self, model: str) -> None:
        """Immediately evict `model` from Ollama VRAM (`keep_alive: 0`)."""
        await self._request(
            "POST",
            "/api/generate",
            json={"model": model, "keep_alive": 0},
        )

    async def evict_other_models(self, target_model: str) -> list[str]:
        """Evict any VRAM-resident model other than `target_model`.

        Returns the list of evicted model names. Fails soft on `/api/ps`
        errors so mocked transports without `/api/ps` remain unaffected.
        """
        try:
            loaded = await self.running_models()
        except OllamaError as exc:
            LOGGER.debug("skipping VRAM eviction check: %s", exc)
            return []

        evicted: list[str] = []
        target_base = target_model.split(":", maxsplit=1)[0]
        for name in loaded:
            if name == target_model or name.split(":", maxsplit=1)[0] == target_base:
                continue
            try:
                await self.unload_model(name)
                evicted.append(name)
            except OllamaError as exc:
                LOGGER.warning("failed to unload previous model %s: %s", name, exc)
        return evicted

    # ------------------------------------------------------------------ #
    # Generation
    # ------------------------------------------------------------------ #

    async def generate_stream(
        self,
        model: str,
        prompt: str,
        *,
        system: str | None = None,
        options: Mapping[str, Any] | None = None,
        num_predict: int | None = None,
    ) -> AsyncIterator[StreamEvent]:
        """Stream a raw-prompt generation (`POST /api/generate`, stream=true).

        Yields StreamEvent items; the final item has done=True and stats.
        """
        payload: dict[str, Any] = {
            "model": model,
            "prompt": prompt,
            "stream": True,
            "keep_alive": self._keep_alive,
        }
        if system is not None:
            payload["system"] = system
        opts: dict[str, Any] = dict(options or {})
        if num_predict is not None:
            opts["num_predict"] = num_predict
        if opts:
            payload["options"] = opts

        client = await self._http()
        try:
            async with client.stream("POST", "/api/generate", json=payload) as resp:
                if resp.status_code == httpx.codes.NOT_FOUND:
                    raise ModelNotFound(f"Model '{model}' not in registry")
                if resp.status_code >= httpx.codes.BAD_REQUEST:
                    body = (await aread(resp))[:500]
                    raise OllamaError(f"/api/generate failed: HTTP {resp.status_code}: {body}")
                async for event in _iter_ndjson(resp):
                    yield _to_stream_event(event)
        except httpx.ConnectError as exc:
            raise OllamaUnavailable(f"Cannot connect to Ollama at {self._base}") from exc
        except httpx.TimeoutException as exc:
            raise OllamaError(f"Generation timed out after {self._timeout}s") from exc
        except httpx.HTTPError as exc:
            raise OllamaError(f"HTTP error during generation: {exc}") from exc

    async def chat_stream(
        self,
        model: str,
        messages: Sequence[Mapping[str, str]],
        *,
        options: Mapping[str, Any] | None = None,
        think: bool | None = None,
    ) -> AsyncIterator[StreamEvent]:
        """Stream a chat completion (`POST /api/chat`, stream=true).

        `messages` is a list of {"role", "content"} mappings. If the local
        build emits reasoning in a separate field it arrives as
        `message.reasoning` and is surfaced as reasoning_delta.
        """
        payload: dict[str, Any] = {
            "model": model,
            "messages": [dict(m) for m in messages],
            "stream": True,
            "keep_alive": self._keep_alive,
        }
        if think is not None:
            payload["think"] = think
        if options:
            payload["options"] = dict(options)

        client = await self._http()
        try:
            async with client.stream("POST", "/api/chat", json=payload) as resp:
                if resp.status_code == httpx.codes.NOT_FOUND:
                    raise ModelNotFound(f"Model '{model}' not in registry")
                if resp.status_code >= httpx.codes.BAD_REQUEST:
                    body = (await aread(resp))[:500]
                    raise OllamaError(f"/api/chat failed: HTTP {resp.status_code}: {body}")
                async for event in _iter_ndjson(resp):
                    yield _to_stream_event(event)
        except httpx.ConnectError as exc:
            raise OllamaUnavailable(f"Cannot connect to Ollama at {self._base}") from exc
        except httpx.TimeoutException as exc:
            raise OllamaError(f"Chat timed out after {self._timeout}s") from exc
        except httpx.HTTPError as exc:
            raise OllamaError(f"HTTP error during chat: {exc}") from exc

    async def generate(
        self,
        model: str,
        prompt: str,
        *,
        system: str | None = None,
        options: Mapping[str, Any] | None = None,
        num_predict: int | None = None,
    ) -> tuple[str, GenerationStats]:
        """Non-streaming convenience: collect generate_stream fully.

        Returns (full_text, stats).
        """
        parts: list[str] = []
        stats = GenerationStats()
        async for ev in self.generate_stream(
            model, prompt, system=system, options=options, num_predict=num_predict
        ):
            parts.append(ev.content_delta)
            if ev.done and ev.stats is not None:
                stats = ev.stats
        return "".join(parts), stats

    async def chat(
        self,
        model: str,
        messages: Sequence[Mapping[str, str]],
        *,
        options: Mapping[str, Any] | None = None,
        think: bool | None = None,
    ) -> tuple[str, str, GenerationStats]:
        """Non-streaming convenience over chat_stream.

        Returns (content, reasoning, stats).
        """
        content_parts: list[str] = []
        reasoning_parts: list[str] = []
        stats = GenerationStats()
        async for ev in self.chat_stream(model, messages, options=options, think=think):
            content_parts.append(ev.content_delta)
            reasoning_parts.append(ev.reasoning_delta)
            if ev.done and ev.stats is not None:
                stats = ev.stats
        return "".join(content_parts), "".join(reasoning_parts), stats


# ---------------------------------------------------------------------- #
# Helpers
# ---------------------------------------------------------------------- #

async def aread(resp: httpx.Response) -> str:
    """Read a streaming response body to text (helper for error paths)."""
    chunks: list[bytes] = []
    async for chunk in resp.aiter_bytes():
        chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")


async def _iter_ndjson(resp: httpx.Response) -> AsyncIterator[dict[str, Any]]:
    """Parse a newline-delimited JSON streaming response."""
    buffer = b""
    async for chunk in resp.aiter_bytes():
        buffer += chunk
        while b"\n" in buffer:
            line, _, rest = buffer.partition(b"\n")
            buffer = rest
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                raise OllamaProtocolError(f"Bad NDJSON chunk: {line[:200]!r}") from exc
    tail = buffer.strip()
    if tail:
        try:
            yield json.loads(tail)
        except json.JSONDecodeError as exc:
            raise OllamaProtocolError(f"Bad NDJSON tail: {tail[:200]!r}") from exc


def _to_stream_event(event: Mapping[str, Any]) -> StreamEvent:
    """Map a raw NDJSON object into a StreamEvent."""
    msg = event.get("message") or {}
    done = bool(event.get("done", False))
    stats = GenerationStats(
        prompt_eval_count=int(event.get("prompt_eval_count", 0) or 0),
        prompt_eval_duration_ns=int(event.get("prompt_eval_duration", 0) or 0),
        eval_count=int(event.get("eval_count", 0) or 0),
        eval_duration_ns=int(event.get("eval_duration", 0) or 0),
        total_duration_ns=int(event.get("total_duration", 0) or 0),
        load_duration_ns=int(event.get("load_duration", 0) or 0),
    ) if done else None
    # Ollama >=0.9 exposes reasoning traces as message.reasoning when the
    # model/template uses them; some GGUFs inline <think> tags instead, which
    # is handled by core.model_interface.split_reasoning, not here.
    return StreamEvent(
        content_delta=str(event.get("response", "") or msg.get("content", "") or ""),
        reasoning_delta=str(msg.get("thinking") or msg.get("reasoning") or ""),
        done=done,
        stats=stats,
        raw=dict(event),
    )
