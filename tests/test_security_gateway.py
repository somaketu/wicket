"""Phase 2 acceptance tests: the approval gateway is the last line of defense.

Every test here encodes one invariant from the spec (section 3):
- AI proposes, human disposes;
- approval binds exact parameters, any modification voids it;
- single-use execution: an approved ticket executes at most once;
- scope/policy/risk run OUTSIDE the LLM;
- everything is audited in a tamper-evident chain.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from security.audit import AuditChain, AuditChainError
from security.gateway import ApprovalBindingError, ApprovalError, ApprovalGateway, GatewayError
from security.risk import classify
from security.schemas import TicketState, ToolRequest
from tests.conftest import make_request, make_scope

# -- proposal pipeline -------------------------------------------------------


def test_in_scope_request_is_queued_for_human(gateway):
    verdict = gateway.submit(make_request())
    assert verdict.allowed and verdict.stage == "queued"
    assert verdict.ticket.state == TicketState.AWAITING_APPROVAL
    assert verdict.ticket.risk.level == "low"


def test_out_of_scope_target_refused_at_scope_stage(gateway):
    verdict = gateway.submit(make_request(target="10.0.0.1"))
    assert not verdict.allowed and verdict.stage == "scope"
    assert verdict.ticket is None
    assert "not inside any in-scope CIDR" in verdict.reasons[0]


def test_excluded_host_beats_included_range(gateway):
    verdict = gateway.submit(make_request(target="192.168.56.200"))
    assert not verdict.allowed and verdict.stage == "scope"
    assert "excluded" in verdict.reasons[0]


def test_unregistered_adapter_disabled_by_policy(gateway):
    verdict = gateway.submit(make_request(adapter="sqlmap"))
    assert not verdict.allowed and verdict.stage == "policy"
    assert any(r.startswith("adapter_disabled") for r in verdict.reasons)
    assert verdict.ticket is None


def test_shell_adapter_rejected_at_schema_level():
    with pytest.raises(ValueError, match="never requests shell"):
        make_request(adapter="bash")


def test_justification_defense_in_depth(gateway):
    """Empty justification dies at pydantic (min_length=1), while whitespace-only
    justification passes pydantic and is caught by the policy layer."""
    from security.policy import check_request

    with pytest.raises(ValueError):
        make_request(justification="")

    padded = make_request(justification="   ")
    violations = check_request(padded, classify(padded), gateway.policy)
    assert any(v.rule == "justification_required" for v in violations)


def test_policy_denied_arg_pattern_blocks_nse_scripts(gateway):
    verdict = gateway.submit(
        make_request(
            adapter="nmap",
            args={"ports": "80,443", "script": "http-title"},
            justification="quick web check",
        )
    )
    assert not verdict.allowed and verdict.stage == "policy"
    assert any("denied_arg" in r for r in verdict.reasons)


def test_case_insensitive_args_caught_by_risk_and_policy(gateway):
    r = classify(make_request(adapter="nmap", args={"timing_template": "t5"}))
    assert r.level == "high"
    verdict = gateway.submit(
        make_request(
            adapter="nmap",
            args={"timing_template": "t5"},
            justification="fast scan",
        )
    )
    assert not verdict.allowed and verdict.stage == "policy"


def test_model_claimed_risk_is_ignored():
    """The request schema has no risk field: risk comes from the classifier."""
    assert not ToolRequest.model_fields.get("risk"), (
        "ToolRequest must not accept a model-declared risk level"
    )


# -- risk classifier ---------------------------------------------------------


def test_risk_base_levels():
    assert classify(make_request(adapter="subfinder")).level == "low"
    assert classify(make_request(adapter="nmap")).level == "medium"
    assert classify(make_request(adapter="totally-unknown-tool")).level == "high"


def test_risk_bumps_for_aggressive_nmap_args():
    r = classify(make_request(adapter="nmap", args={"timing_template": "T5"}))
    assert r.level == "high"
    assert any("timing" in reason for reason in r.reasons)


def test_risk_bump_is_one_step_not_a_jump():
    r = classify(make_request(adapter="nmap", args={"timing_template": "T4"}))
    assert r.level == "high"


# -- approval binding & single-use execution ---------------------------------


def test_approve_then_verify_for_execution(gateway):
    v = gateway.submit(make_request())
    h = v.ticket.task_hash
    gateway.approve(h)
    gateway.verify_for_execution(
        h,
        adapter="dnsx",
        target="lab01.example.local",
        args={"type": "A"},
        risk="low",
    )


def test_executed_ticket_cannot_execute_twice(gateway):
    v = gateway.submit(make_request())
    h = v.ticket.task_hash
    gateway.approve(h)
    gateway.verify_for_execution(
        h,
        adapter="dnsx",
        target="lab01.example.local",
        args={"type": "A"},
        risk="low",
    )
    gateway.mark_executed(h)
    with pytest.raises(ApprovalError, match="executed"):
        gateway.verify_for_execution(
            h,
            adapter="dnsx",
            target="lab01.example.local",
            args={"type": "A"},
            risk="low",
        )


def test_modified_args_void_the_approval(gateway):
    v = gateway.submit(make_request())
    h = v.ticket.task_hash
    gateway.approve(h)
    with pytest.raises(ApprovalBindingError):
        gateway.verify_for_execution(
            h,
            adapter="dnsx",
            target="lab01.example.local",
            args={"type": "AAAA"},
            risk="low",
        )


def test_modified_target_voids_the_approval(gateway):
    v = gateway.submit(make_request())
    h = v.ticket.task_hash
    gateway.approve(h)
    with pytest.raises(ApprovalBindingError):
        gateway.verify_for_execution(
            h,
            adapter="dnsx",
            target="192.168.56.14",
            args={"type": "A"},
            risk="low",
        )


def test_unapproved_ticket_cannot_execute(gateway):
    v = gateway.submit(make_request())
    h = v.ticket.task_hash
    with pytest.raises(ApprovalError, match="awaiting_approval"):
        gateway.verify_for_execution(
            h,
            adapter="dnsx",
            target="lab01.example.local",
            args={"type": "A"},
            risk="low",
        )


def test_rejected_ticket_cannot_be_approved(gateway):
    v = gateway.submit(make_request())
    h = v.ticket.task_hash
    gateway.reject(h, "out of engagement budget")
    with pytest.raises(ApprovalError, match="rejected"):
        gateway.approve(h)


def test_approval_expires_after_ttl(gateway, clock):
    v = gateway.submit(make_request())
    h = v.ticket.task_hash
    gateway.approve(h)
    clock.advance(600)
    with pytest.raises(ApprovalError, match="expired"):
        gateway.verify_for_execution(
            h,
            adapter="dnsx",
            target="lab01.example.local",
            args={"type": "A"},
            risk="low",
        )


def test_unknown_hash_refused(gateway):
    with pytest.raises(ApprovalError, match="unknown"):
        gateway.approve("0" * 64)


# -- audit chain & restart replay --------------------------------------------


def test_audit_chain_verifies_clean(audit):
    audit.append({"type": "proposed", "adapter": "dnsx"})
    audit.append({"type": "approved", "adapter": "dnsx"})
    ok, bad_seq = audit.verify()
    assert ok and bad_seq == 0


def test_audit_chain_detects_tampering(audit):
    audit.append({"type": "proposed", "adapter": "dnsx"})
    audit.append({"type": "approved", "adapter": "dnsx"})
    lines = audit.path.read_text().splitlines()
    tampered = json.loads(lines[0])
    tampered["event"]["adapter"] = "nuclei"
    lines[0] = json.dumps(tampered)
    audit.path.write_text("\n".join(lines) + "\n")
    ok, bad_seq = audit.verify()
    assert not ok and bad_seq == 1


def test_tickets_survive_process_restart(audit_path, clock, policy):
    g1 = ApprovalGateway(
        make_scope(), policy, AuditChain(audit_path, clock=clock), clock=clock
    )
    v = g1.submit(make_request())
    h = v.ticket.task_hash
    g1.approve(h, approver="alice")

    g2 = ApprovalGateway(
        make_scope(), policy, AuditChain(audit_path, clock=clock), clock=clock
    )
    g2.verify_for_execution(
        h,
        adapter="dnsx",
        target="lab01.example.local",
        args={"type": "A"},
        risk="low",
    )


def test_tampered_log_makes_gateway_refuse_to_start(audit_path, clock, policy):
    g1 = ApprovalGateway(
        make_scope(), policy, AuditChain(audit_path, clock=clock), clock=clock
    )
    g1.submit(make_request(args={"type": "A"}))

    log = Path(audit_path)
    lines = log.read_text().splitlines()
    rec = json.loads(lines[0])
    rec["event"]["request"]["args"] = {"type": "AAAA"}
    lines[0] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    log.write_text("\n".join(lines) + "\n")

    with pytest.raises(GatewayError, match="tampered"):
        ApprovalGateway(
            make_scope(), policy, AuditChain(audit_path, clock=clock), clock=clock
        )


def test_scope_refusal_is_audited(gateway):
    gateway.submit(make_request(target="8.8.8.8"))
    events = [r["event"]["type"] for r in gateway.audit.records()]
    assert "scope_refused" in events


def test_every_ticket_event_is_chained(gateway):
    v = gateway.submit(make_request())
    gateway.approve(v.ticket.task_hash)
    recs = gateway.audit.records()
    assert [r["event"]["type"] for r in recs] == ["proposed", "approved"]
    assert recs[1]["prev"] == recs[0]["hash"]
    ok, _ = gateway.audit.verify()
    assert ok


def test_risk_bumps_nuclei_with_explicit_templates():
    """ISSUE-039: the bump rule must key on the REAL 'templates' field.

    The previous rule matched 'exploit'/'interactsh_urls'/'local_templates',
    which are not fields of NucleiArgs (extra='forbid') - dead code that never
    fired once.
    """
    r = classify(
        make_request(
            adapter="nuclei", args={"templates": ["cves/2023/CVE-2023-1234.yaml"]}
        )
    )
    assert r.level == "high"
    assert any("templates" in reason for reason in r.reasons)


def test_risk_does_not_bump_nuclei_with_default_templates():
    r = classify(make_request(adapter="nuclei", args={"templates": []}))
    assert r.level == "medium"


def test_audit_chain_detects_tail_truncation_via_checkpoint(audit):
    """Deleting the last line(s) leaves a hash-valid prefix, so the external
    .checkpoint sentinel must catch the truncation at first_bad_seq."""
    audit.append({"type": "proposed", "adapter": "dnsx"})
    audit.append({"type": "approved", "adapter": "dnsx"})
    audit.append({"type": "executed", "adapter": "dnsx"})

    lines = audit.path.read_text().splitlines()
    audit.path.write_text("\n".join(lines[:2]) + "\n")

    ok, bad_seq = audit.verify()
    assert not ok and bad_seq == 3


def test_audit_chain_detects_truncate_and_reforge_at_checkpoint(audit):
    """Truncating seq 2 and attempting to append a forged seq 2 raises
    AuditChainError rather than overwriting the external checkpoint."""
    audit.append({"type": "proposed", "adapter": "dnsx"})
    audit.append({"type": "approved", "adapter": "dnsx"})

    lines = audit.path.read_text().splitlines()
    audit.path.write_text(lines[0] + "\n")

    reopened = AuditChain(audit.path)
    with pytest.raises(AuditChainError, match="bad seq 2"):
        reopened.append({"type": "rejected", "adapter": "dnsx"})

    ok, bad_seq = reopened.verify()
    assert not ok and bad_seq == 2


def test_audit_chain_detects_truncation_even_without_checkpoint_via_min_seq(tmp_path):
    """If an attacker also deletes .checkpoint, an external min_seq sentinel
    (e.g. from SQLite or operator receipt) still catches tail truncation."""
    log = tmp_path / "audit.jsonl"
    chain = AuditChain(log)
    chain.append({"type": "proposed", "adapter": "dnsx"})
    chain.append({"type": "approved", "adapter": "dnsx"})

    chain.checkpoint_path.unlink()
    log.write_text("")

    ok_unbounded, _ = AuditChain(log).verify()
    assert ok_unbounded

    ok_pinned, bad_seq = AuditChain(log).verify(min_seq=2)
    assert not ok_pinned and bad_seq == 1


def test_truncated_log_makes_gateway_refuse_to_start(audit_path, clock, policy):
    g1 = ApprovalGateway(
        make_scope(), policy, AuditChain(audit_path, clock=clock), clock=clock
    )
    v = g1.submit(make_request())
    g1.approve(v.ticket.task_hash, approver="alice")

    log = Path(audit_path)
    lines = log.read_text().splitlines()
    log.write_text(lines[0] + "\n")

    with pytest.raises(GatewayError, match="tampered"):
        ApprovalGateway(
            make_scope(), policy, AuditChain(audit_path, clock=clock), clock=clock
        )


def test_unregistered_naabu_fails_closed_at_risk_and_policy(gateway):
    """ISSUE-042: naabu has no registered adapter; risk must fail closed to
    HIGH (not a stale MEDIUM entry in BASE_RISK) and policy must refuse it."""
    r = classify(make_request(adapter="naabu", args={}))
    assert r.level == "high"
    verdict = gateway.submit(make_request(adapter="naabu", args={}))
    assert not verdict.allowed
    assert verdict.stage == "policy"
