"""Deterministic risk classification.

The model may CLAIM a risk level in its proposal, but that claim is ignored:
risk is derived from (adapter, args) by fixed rules here. The classifier is a
pure function - no I/O, no LLM, no state - so it is trivially testable and
cannot be talked into upgrading itself.
"""

from __future__ import annotations

import json
import re

from security.schemas import RiskAssessment, RiskLevel, ToolRequest

# Base risk per adapter. Conservative defaults: anything unknown is HIGH
# (fail closed). URO stays LOW - it only de-duplicates/filters URLs, it never
# touches the target.
BASE_RISK: dict[str, RiskLevel] = {
    "subfinder": RiskLevel.LOW,
    "uro": RiskLevel.LOW,
    "dnsx": RiskLevel.LOW,
    "httpx": RiskLevel.LOW,
    "nmap": RiskLevel.MEDIUM,
    "nuclei": RiskLevel.MEDIUM,
    "naabu": RiskLevel.MEDIUM,
}

# (adapter-or-"*", compiled-args-regex, reason): any match bumps the level one
# step. Regexes run case-insensitively against the sorted JSON dump of args,
# so both arg keys and string values are covered regardless of casing.
BUMP_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "*",
        re.compile(r'"script"\s*:', re.IGNORECASE),
        "script engines (e.g. nmap NSE) can execute arbitrary code on the target",
    ),
    (
        "*",
        re.compile(r'"timing_template"\s*:\s*"?t[45]"?', re.IGNORECASE),
        "aggressive timing can disrupt fragile services",
    ),
    (
        "*",
        re.compile(
            r'"(?:aggressive|os_detection|service_detection|version_intensity)"',
            re.IGNORECASE,
        ),
        "deep fingerprinting increases target-side load and fragility",
    ),
    (
        "nuclei",
        re.compile(r'"templates"\s*:\s*\[\s*"[^"]+"', re.IGNORECASE),
        "explicitly selected nuclei templates narrow the run to specific "
        "vulnerability classes chosen by the proposer",
    ),
    (
        "*",
        re.compile(r'"(?:brute|brute_force|wordlist)"', re.IGNORECASE),
        "brute forcing generates heavy load and account lockouts",
    ),
]

_BUMP = {
    RiskLevel.LOW: RiskLevel.MEDIUM,
    RiskLevel.MEDIUM: RiskLevel.HIGH,
    RiskLevel.HIGH: RiskLevel.HIGH,
}


def classify(request: ToolRequest) -> RiskAssessment:
    level = BASE_RISK.get(request.adapter, RiskLevel.HIGH)
    reasons: list[str] = [f"base risk for adapter {request.adapter!r}: {level.value}"]

    args_json = json.dumps(request.args, sort_keys=True)
    for adapter_pattern, arg_re, reason in BUMP_RULES:
        if adapter_pattern not in ("*", request.adapter):
            continue
        if arg_re.search(args_json):
            level = _BUMP[level]
            reasons.append(f"bumped to {level.value}: {reason}")

    reasons.append(f"final risk: {level.value}")
    return RiskAssessment(level=level, reasons=reasons)
