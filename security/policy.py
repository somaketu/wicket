"""Engagement policy: what the model is allowed to ask for at all.

Policy is data (YAML), not code - the operator edits config/policy.yaml and
nothing else. Checks here are deliberately crude and fail closed: if a rule
cannot be evaluated, it is a violation, never a pass.

Scope (which targets) lives in the Rust engine; policy (which tools, which
arguments, which risk ceiling) lives here.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, ValidationError

from security.schemas import RiskAssessment, RiskLevel, ToolRequest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY_PATH = PROJECT_ROOT / "config" / "policy.yaml"


class PolicyError(Exception):
    """Raised when the policy file itself is missing or invalid."""


class AdapterPolicy(BaseModel):
    """Per-tool rules."""

    max_risk: RiskLevel = RiskLevel.MEDIUM
    enabled: bool = True
    # Regexes matched (case-insensitively) against the JSON-serialized `args`
    # object. Intentionally broad: arg keys AND string values are covered.
    denied_arg_patterns: list[str] = Field(default_factory=list)


class PolicyConfig(BaseModel):
    require_justification: bool = True
    # An approval older than this is dead: the operator must re-approve with
    # fresh eyes, not rubber-stamp decisions made an hour ago.
    approval_ttl_s: int = Field(default=300, ge=10, le=86400)
    default_max_risk: RiskLevel = RiskLevel.MEDIUM
    # Adapter names not present here use default_max_risk but are DISABLED
    # unless listed with enabled=true (fail closed on unknown tools).
    adapters: dict[str, AdapterPolicy] = Field(default_factory=dict)

    def adapter_policy(self, adapter: str) -> AdapterPolicy:
        """Unknown adapters get a disabled, conservative default."""
        return self.adapters.get(
            adapter,
            AdapterPolicy(max_risk=self.default_max_risk, enabled=False),
        )


class PolicyViolation(BaseModel):
    rule: str
    detail: str


@lru_cache(maxsize=4)
def load_policy_cached(path: str | None = None) -> PolicyConfig:
    return load_policy(path)


def load_policy(path: str | Path | None = None) -> PolicyConfig:
    policy_path = Path(path) if path else DEFAULT_POLICY_PATH
    if not policy_path.is_file():
        raise PolicyError(f"Policy file not found: {policy_path}")
    try:
        raw = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PolicyError(f"Invalid YAML in {policy_path}: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("policy"), dict):
        raise PolicyError(f"{policy_path} must contain a top-level 'policy:' mapping")
    try:
        return PolicyConfig.model_validate(raw["policy"])
    except ValidationError as exc:
        lines = [f"  {'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()]
        raise PolicyError("Policy validation failed:\n" + "\n".join(lines)) from exc


def check_request(
    request: ToolRequest, risk: RiskAssessment, policy: PolicyConfig
) -> list[PolicyViolation]:
    """Return all violations (empty list = allowed). Never raises on bad
    requests: a malformed request is just refused with reasons."""
    violations: list[PolicyViolation] = []
    ap = policy.adapter_policy(request.adapter)

    if not ap.enabled:
        violations.append(
            PolicyViolation(
                rule="adapter_disabled",
                detail=f"adapter {request.adapter!r} is not enabled by policy "
                f"(unknown tools default to disabled)",
            )
        )
    if not risk.level.allows(ap.max_risk):
        violations.append(
            PolicyViolation(
                rule="risk_ceiling",
                detail=f"classified risk {risk.level.value} exceeds policy ceiling "
                f"{ap.max_risk.value} for adapter {request.adapter!r}",
            )
        )
    if policy.require_justification and not request.justification.strip():
        violations.append(
            PolicyViolation(rule="justification_required", detail="empty justification")
        )

    args_json = json.dumps(request.args, sort_keys=True)
    for pattern in ap.denied_arg_patterns:
        try:
            hit = re.search(pattern, args_json, re.IGNORECASE)
        except re.error as exc:
            violations.append(
                PolicyViolation(
                    rule="policy_broken",
                    detail=f"adapter {request.adapter!r} has invalid denied_arg_pattern "
                    f"{pattern!r}: {exc}",
                )
            )
            continue
        if hit:
            violations.append(
                PolicyViolation(
                    rule="denied_arg",
                    detail=f"args match denied pattern {pattern!r} "
                    f"(matched {hit.group(0)!r})",
                )
            )
    return violations
