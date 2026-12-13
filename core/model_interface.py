"""Model interface: single entry point to the local LLM.

Phase 1 scope:
- Model availability + metadata verification (name, quantization, context).
- Reasoning-trace handling (`<think>` blocks / message.reasoning) so callers
  always receive a clean answer plus an optional trace.
- Structured-output helper: ask the model for JSON, validate with Pydantic,
  retry once on malformed output. Reliability first: no silent fallbacks.

The interface is transport-level only: it never decides *what* to run and it
never executes anything. Command execution belongs to the (later-phase)
approval gateway and registered adapters.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, TypeVar

from pydantic import BaseModel, ValidationError

from core.config import OllamaConfig
from core.ollama_client import (
    AsyncOllamaClient,
    GenerationStats,
    OllamaError,
)

LOGGER = logging.getLogger(__name__)

T = TypeVar("T", bound=BaseModel)

THINK_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL | re.IGNORECASE)
SECTION_THINK_RE = re.compile(
    r"^\s*#+\s*Technical Analysis\s*&\s*Reasoning\s*\n(.*?)\n\s*#+\s*Final Response\s*\n(.*)$",
    re.DOTALL | re.IGNORECASE,
)
CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.MULTILINE)


@dataclass(frozen=True)
class VerifiedModel:
    """Result of verifying the configured model against the local runtime."""

    registry_name: str
    quantization: str
    parameter_size: str
    size_bytes: int
    context_length: int | None
    capabilities: tuple[str, ...]

    def summary(self) -> str:
        ctx = f"{self.context_length:,}" if self.context_length else "unknown"
        size_mb = self.size_bytes / (1024 * 1024)
        return (
            f"{self.registry_name} | quant={self.quantization} | params={self.parameter_size} "
            f"| file={size_mb:.0f}MB | ctx={ctx} | caps={','.join(self.capabilities) or 'n/a'}"
        )


@dataclass(frozen=True)
class ReasonedAnswer:
    """Clean answer plus any reasoning trace emitted by the model."""

    answer: str
    reasoning: str
    stats: GenerationStats


def split_reasoning(text: str) -> tuple[str, str]:
    """Split inline ``<think>...</think>`` traces from the visible answer.

    Handles GGUF builds that inline the trace in content. Reasoning delivered
    in a separate API field is already split at transport level.
    """
    traces = THINK_RE.findall(text)
    if traces:
        answer = THINK_RE.sub("", text).strip()
        return answer, "\n\n".join(t.strip() for t in traces)
    sec = SECTION_THINK_RE.match(text)
    if sec:
        return sec.group(2).strip(), sec.group(1).strip()
    if "\n#end\n" in text or text.rstrip().endswith("#end"):
        thought, _, rest = text.partition("#end")
        return rest.strip(), thought.strip()
    return text.strip(), ""


def extract_json_object(text: str) -> str:
    """Extract the outermost JSON object from model text.

    Strips code fences first; then scans for a balanced {...} block. Raises
    ValueError if no balanced object is found (caller decides on retry).
    """
    stripped = CODE_FENCE_RE.sub("", text).strip()
    start = stripped.find("{")
    if start == -1:
        raise ValueError("No JSON object found in model output")
    depth = 0
    in_string = False
    escape = False
    for idx in range(start, len(stripped)):
        ch = stripped[idx]
        if escape:
            escape = False
            continue
        if ch == "\\":
            escape = True
            continue
        if ch == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return stripped[start : idx + 1]
    raise ValueError("Unbalanced JSON object in model output")


class ModelInterface:
    """Facade over AsyncOllamaClient bound to the configured primary model."""

    def __init__(self, client: AsyncOllamaClient, cfg: OllamaConfig) -> None:
        self._client = client
        self._cfg = cfg

    @property
    def model_name(self) -> str:
        return self._cfg.model

    def for_model(self, model: str) -> ModelInterface:
        """Return a ModelInterface bound to `model` sharing the same client & sampling."""
        if model == self._cfg.model:
            return self
        return ModelInterface(self._client, self._cfg.model_copy(update={"model": model}))

    def default_options(self, num_predict: int | None = None) -> dict[str, Any]:
        opts: dict[str, Any] = {
            "num_ctx": self._cfg.num_ctx,
            "temperature": self._cfg.temperature,
            "top_p": self._cfg.top_p,
            "repeat_penalty": self._cfg.repeat_penalty,
        }
        if num_predict is not None:
            opts["num_predict"] = num_predict
        return opts

    # ------------------------------------------------------------------ #
    # Verification (Phase 1 acceptance)
    # ------------------------------------------------------------------ #

    async def verify_model(self) -> VerifiedModel:
        """Confirm the configured model exists locally and read its metadata.

        Raises ModelNotFound / OllamaError from the client when absent.
        """
        info = await self._client.require_model(self._cfg.model)
        meta = await self._client.show(self._cfg.model)
        model_info = meta.get("model_info", {}) or {}
        ctx = None
        for key, value in model_info.items():
            if key.endswith("context_length"):
                ctx = int(value)
                break
        caps = tuple(meta.get("capabilities", []) or [])
        return VerifiedModel(
            registry_name=info.name,
            quantization=info.quantization,
            parameter_size=info.parameter_size,
            size_bytes=info.size_bytes,
            context_length=ctx,
            capabilities=caps,
        )

    # ------------------------------------------------------------------ #
    # Generation
    # ------------------------------------------------------------------ #

    async def chat(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        num_predict: int | None = None,
        options: Mapping[str, Any] | None = None,
        think: bool | None = None,
    ) -> ReasonedAnswer:
        """Chat with the configured model; splits reasoning from answer."""
        merged = self.default_options(num_predict)
        if options:
            merged.update(options)
        content, reasoning, stats = await self._client.chat(
            self._cfg.model, messages, options=merged, think=think
        )
        # Some builds inline <think> in content even when a reasoning field exists.
        clean, inline_trace = split_reasoning(content)
        all_reasoning = "\n\n".join(p for p in (reasoning, inline_trace) if p)
        return ReasonedAnswer(answer=clean, reasoning=all_reasoning, stats=stats)

    async def generate(self, prompt: str, *, system: str | None = None,
                       num_predict: int | None = None) -> ReasonedAnswer:
        text, stats = await self._client.generate(
            self._cfg.model,
            prompt,
            system=system,
            options=self.default_options(num_predict),
        )
        answer, trace = split_reasoning(text)
        return ReasonedAnswer(answer=answer, reasoning=trace, stats=stats)

    # ------------------------------------------------------------------ #
    # Structured output
    # ------------------------------------------------------------------ #

    async def structured(
        self,
        instruction: str,
        schema: type[T],
        *,
        system: str | None = None,
        num_predict: int | None = None,
        max_retries: int = 1,
    ) -> T:
        """Ask the model for JSON conforming to `schema` and validate it.

        One repair round is attempted on malformed output by default. Failure
        raises OllamaError after retries -- never a silent fallback.
        """
        schema_json = json.dumps(schema.model_json_schema(), indent=2)
        sys_prompt = (system + "\n\n" if system else "") + (
            "You must reply with a single JSON object and nothing else. "
            "Do not wrap it in prose. Do not add commentary."
        )
        user_prompt = (
            f"{instruction}\n\n"
            f"Reply with exactly one JSON object validating this schema:\n{schema_json}"
        )
        messages = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": user_prompt},
        ]
        last_error: Exception | None = None
        for attempt in range(max_retries + 1):
            result = await self.chat(messages, num_predict=num_predict, think=False)
            try:
                blob = extract_json_object(result.answer)
                return schema.model_validate_json(blob)
            except (ValueError, ValidationError) as exc:
                last_error = exc
                LOGGER.warning("Structured output attempt %d failed: %s", attempt + 1, exc)
                if attempt < max_retries:
                    messages.append({"role": "assistant", "content": result.answer[:2000]})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                "That was not valid JSON for the requested schema. "
                                "Reply again with exactly one JSON object matching the "
                                "schema. No prose, no code fences."
                            ),
                        }
                    )
        raise OllamaError(
            f"Model failed to produce valid JSON for {schema.__name__} "
            f"after {max_retries + 1} attempts: {last_error}"
        ) from last_error
