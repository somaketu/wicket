"""One-call construction of the approval gateway from YAML config.

Used by the CLI now and by Phase 3/4 agent loops later, so there is exactly
one place that knows how scope + policy + audit fit together.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from wicket_scope import ScopeChecker

from core.config import PROJECT_ROOT
from security.audit import AuditChain
from security.gateway import ApprovalGateway
from security.policy import load_policy
from security.schemas import RiskLevel

DEFAULT_SCOPE_PATH = PROJECT_ROOT / "config" / "scope.yaml"
DEFAULT_POLICY_PATH = PROJECT_ROOT / "config" / "policy.yaml"
DEFAULT_AUDIT_PATH = PROJECT_ROOT / "logs" / "audit.jsonl"


class ScopeConfigError(Exception):
    """Raised when config/scope.yaml is missing or invalid."""


def load_scope(path: str | Path | None = None) -> ScopeChecker:
    scope_path = Path(path) if path else DEFAULT_SCOPE_PATH
    if not scope_path.is_file():
        raise ScopeConfigError(f"Scope file not found: {scope_path}")
    try:
        raw = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ScopeConfigError(f"Invalid YAML in {scope_path}: {exc}") from exc
    try:
        body = raw["scope"]
        return ScopeChecker(
            include_cidrs=[str(c) for c in body.get("include_cidrs", [])],
            include_domains=[str(d) for d in body.get("include_domains", [])],
            exclude_cidrs=[str(c) for c in body.get("exclude_cidrs", [])],
            exclude_domains=[str(d) for d in body.get("exclude_domains", [])],
            allow_wildcard=bool(body.get("allow_wildcard", False)),
        )
    except (KeyError, TypeError, ValueError) as exc:
        # ScopeEngine refuses malformed input; surface it precisely either way.
        raise ScopeConfigError(f"Invalid scope definition in {scope_path}: {exc}") from exc


def build_gateway(
    audit_path: str | Path | None = None,
    scope_path: str | Path | None = None,
    policy_path: str | Path | None = None,
) -> ApprovalGateway:
    """Construct the gateway; fails closed on any config problem."""
    scope = load_scope(scope_path)
    policy = load_policy(policy_path)
    audit = AuditChain(Path(audit_path) if audit_path else DEFAULT_AUDIT_PATH)
    return ApprovalGateway(scope, policy, audit)


def risk_from_str(level: str) -> RiskLevel:
    try:
        return RiskLevel(level)
    except ValueError as exc:
        raise ValueError(f"invalid risk level {level!r} (want low|medium|high)") from exc
