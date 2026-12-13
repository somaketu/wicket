"""System-prompt construction for specialist agents."""

from __future__ import annotations

import json

from core.config import PROJECT_ROOT
from integrations.registry import get_adapter, list_adapters

PROMPTS_DIR = PROJECT_ROOT / "prompts"
AVAILABLE_SPECIALISTS = ("recon", "webscan")

# Presentation-level menu filter per persona: which registered adapters the
# specialist is STEERED toward. This is advice in the system prompt, NOT
# enforcement - the gateway + policy layer remain the only enforcement point
# for what actually runs. None = advertise the full live registry.
SPECIALIST_TOOLS: dict[str, tuple[str, ...] | None] = {
    "recon": None,
    "webscan": ("httpx", "nuclei", "uro"),
}


class PromptError(Exception):
    """Raised when a specialist prompt file is missing or unknown."""


def load_persona(specialist: str) -> str:
    if specialist not in AVAILABLE_SPECIALISTS:
        raise PromptError(
            f"unknown specialist {specialist!r} (available: "
            f"{', '.join(AVAILABLE_SPECIALISTS)})"
        )
    path = PROMPTS_DIR / f"{specialist}_specialist.md"
    if not path.is_file():
        raise PromptError(f"persona file not found: {path}")
    return path.read_text(encoding="utf-8")


def tool_menu(specialist: str | None = None) -> str:
    """Render advertised tools straight from the live registry + Pydantic schemas.

    With a specialist that has an entry in SPECIALIST_TOOLS, only that
    persona's subset is advertised; the gateway still validates every
    proposal against the full policy regardless of what the menu shows.
    """
    allowed = SPECIALIST_TOOLS.get(specialist) if specialist else None
    names = (
        list_adapters()
        if allowed is None
        else [n for n in list_adapters() if n in allowed]
    )
    lines = ["TOOLS you may propose (exactly these, no others):"]
    for name in names:
        schema_json = json.dumps(
            get_adapter(name).args_schema.model_json_schema(),
            separators=(",", ":"),
        )
        lines.append(f"- {name}: args must match schema {schema_json}")
    return "\n".join(lines)


DECISION_CONTRACT = """
DECISION CONTRACT - your ENTIRE reply must be exactly one JSON object:
{"action": "propose", "adapter": "<name>", "target": "<host>",
  "args": {"<schema fields only>"},
  "justification": "<one sentence: WHY this is the right next step>"}
or, when the goal is achieved (or genuinely impossible with the tools above):
{"action": "done", "summary": "<what was queued and why that suffices>"}

RULES:
- Propose ONE tool call per step. Wait for the gateway verdict before deciding.
- `args` may contain ONLY fields from the tool's schema above.
- If a proposal is REFUSED, read the refusal reasons, adapt, and propose a
  different tool/target/args. Never repeat an identical refused proposal.
- Do NOT claim you ran anything or found anything. You only propose; a human
  decides whether anything runs. Your `summary` must describe what was QUEUED.
- Stay strictly inside the stated goal.
"""


def build_system_prompt(specialist: str) -> str:
    """Full system prompt: persona + live tool menu + decision contract."""
    parts = [
        load_persona(specialist).strip(),
        tool_menu(specialist),
        DECISION_CONTRACT.strip(),
    ]
    return "\n\n".join(parts)
