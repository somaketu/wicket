"""Deterministic Markdown engagement report generator (zero LLM calls).

Joins tamper-evident `AuditChain` approval provenance with SQLite `WicketStore`
execution digests (`raw_sha256`) and normalized records. Fails closed if
`AuditChain.verify()` detects tampering or tail truncation, and escapes all
untrusted tool-output fields so attacker-controlled banners cannot inject
Markdown links or HTML into the rendered report.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from security.audit import AuditChain, AuditChainError
from storage.db import StorageError, WicketStore


class ReportError(Exception):
    """Raised when an engagement report cannot be verified or generated."""


def _fmt_ts(ts: float | int | None) -> str:
    if ts is None:
        return "n/a"
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _escape_md(value: Any, *, max_len: int = 240) -> str:
    """Escape untrusted strings so tool output cannot inject Markdown or HTML."""
    raw = str(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ").strip()
    if len(raw) > max_len:
        raw = raw[: max_len - 3] + "..."
    for ch in ("\\", "`", "|", "<", ">", "[", "]", "*", "_"):
        raw = raw.replace(ch, f"\\{ch}")
    return raw or "-"


def _record_ticket_event(slot: dict[str, Any], rec: dict[str, Any], ev: dict[str, Any]) -> None:
    etype = ev.get("type")
    if etype == "proposed":
        req = ev.get("request", {})
        slot["proposed"] = {
            "ts": rec.get("ts"),
            "seq": rec.get("seq"),
            "adapter": req.get("adapter", ""),
            "target": req.get("target", ""),
            "engagement": req.get("engagement", "default"),
            "justification": req.get("justification", ""),
            "risk": ev.get("risk", ""),
        }
    elif etype == "approved":
        slot["approved"] = {
            "ts": rec.get("ts"),
            "seq": rec.get("seq"),
            "approver": ev.get("approver", "operator"),
        }
    elif etype == "rejected":
        slot["rejected"] = {
            "ts": rec.get("ts"),
            "seq": rec.get("seq"),
            "reason": ev.get("reason", ""),
        }
    elif etype == "executed":
        slot["executed"] = {"ts": rec.get("ts"), "seq": rec.get("seq")}


def _collect_audit_index(
    records: list[dict[str, Any]],
    engagement: str | None,
) -> tuple[dict[str, dict[str, Any]], Counter[str]]:
    """Index ticket lifecycle events and refusal counters for the target engagement."""
    all_tickets: dict[str, dict[str, Any]] = {}
    refusals: Counter[str] = Counter()

    for rec in records:
        ev = rec.get("event", {})
        etype = ev.get("type")
        th = ev.get("task_hash")
        if th:
            _record_ticket_event(all_tickets.setdefault(th, {}), rec, ev)
        if etype in ("scope_refused", "policy_refused"):
            req_eng = ev.get("request", {}).get("engagement", "default")
            if engagement is None or req_eng == engagement:
                refusals[etype] += 1
        elif etype == "agent_rejected":
            ev_eng = ev.get("engagement", "default")
            if engagement is None or ev_eng == engagement:
                refusals[etype] += 1

    scoped_tickets = {
        th: info
        for th, info in all_tickets.items()
        if "proposed" in info
        and (engagement is None or info["proposed"].get("engagement") == engagement)
    }
    return scoped_tickets, refusals


def _render_summary(
    *,
    now: datetime,
    title_eng: str,
    event_count: int,
    head_hash: str,
    tickets: dict[str, dict[str, Any]],
    executed_count: int,
    findings_count: int,
    refusals: Counter[str],
    session: dict[str, Any] | None,
) -> list[str]:
    approved_count = sum(1 for t in tickets.values() if "approved" in t)
    rejected_count = sum(1 for t in tickets.values() if "rejected" in t)
    audit_cell = f"`VERIFIED` ({event_count} events, head `{head_hash[:16]}...`)"
    tickets_cell = f"{len(tickets)} ({approved_count} approved, {rejected_count} rejected)"

    lines = [
        f"# WICKET Engagement Report — {_escape_md(title_eng, max_len=120)}",
        "",
        "## 1. Provenance & Integrity Summary",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Generated (UTC) | `{now.strftime('%Y-%m-%dT%H:%M:%SZ')}` |",
        f"| Engagement | `{_escape_md(title_eng, max_len=120)}` |",
        f"| Audit Chain Status | {audit_cell} |",
        f"| Proposed Tickets | {tickets_cell} |",
        f"| Executed Tickets | {executed_count} |",
        f"| Normalized Findings | {findings_count} |",
        (
            f"| Blocked Proposals | scope={refusals['scope_refused']}, "
            f"policy={refusals['policy_refused']}, "
            f"pre-gateway={refusals['agent_rejected']} |"
        ),
    ]
    if session is not None:
        spec_esc = _escape_md(session["specialist"], max_len=64)
        stat_esc = _escape_md(session["status"], max_len=32)
        lines.extend(
            [
                f"| Specialist / Status | `{spec_esc}` (`{stat_esc}`) |",
                f"| Operator Goal | {_escape_md(session['goal'], max_len=240)} |",
            ]
        )
    return lines


def _render_operations(joined_execs: list[tuple[str, dict[str, Any], dict[str, Any]]]) -> list[str]:
    lines = ["", "## 2. Approved & Executed Operations", ""]
    if not joined_execs:
        lines.append("_No executed tickets recorded for this engagement._")
        return lines

    lines.extend(
        [
            "| Ticket | Adapter | Target | Risk | Approver | Exit | Duration | Raw SHA-256 |",
            "|---|---|---|---|---|---|---|---|",
        ]
    )
    for th, tinfo, ex in joined_execs:
        approver = tinfo.get("approved", {}).get("approver", "unlinked")
        lines.append(
            f"| `{th[:12]}` "
            f"| `{_escape_md(ex['adapter'], max_len=32)}` "
            f"| `{_escape_md(ex['target'], max_len=96)}` "
            f"| `{_escape_md(ex['risk'], max_len=16)}` "
            f"| {_escape_md(approver, max_len=48)} "
            f"| `{ex['exit_code']}` "
            f"| `{ex['duration_s']:.2f}s` "
            f"| `{ex['raw_sha256'][:16]}...` |"
        )

    lines.extend(["", "### Execution Provenance Details", ""])
    for th, tinfo, ex in joined_execs:
        prop = tinfo.get("proposed", {})
        appr = tinfo.get("approved", {})
        exec_ev = tinfo.get("executed", {})
        just = _escape_md(prop.get("justification", "-"), max_len=240)
        adp_esc = _escape_md(ex["adapter"], max_len=32)
        tgt_esc = _escape_md(ex["target"], max_len=96)
        apr_esc = _escape_md(appr.get("approver", "n/a"), max_len=48)
        exec_ts = _fmt_ts(exec_ev.get("ts") or ex["executed_ts"])
        trunc_flag = bool(ex["truncated"])
        lines.extend(
            [
                f"- **`{th[:12]}` (`{adp_esc}` -> `{tgt_esc}`)**",
                f"  - Justification: {just}",
                (
                    f"  - Timeline (UTC): proposed `{_fmt_ts(prop.get('ts'))}` -> "
                    f"approved `{_fmt_ts(appr.get('ts'))}` by `{apr_esc}` -> "
                    f"executed `{exec_ts}`"
                ),
                f"  - Evidence SHA-256: `{ex['raw_sha256']}` (truncated={trunc_flag})",
            ]
        )
    return lines


def _render_findings(scoped_records: list[dict[str, Any]]) -> list[str]:
    lines = ["", "## 3. Normalized Findings (Untrusted Tool Output)", ""]
    if not scoped_records:
        lines.append("_No normalized findings recorded._")
        return lines

    by_type = Counter(r["record_type"] for r in scoped_records)
    summary_bits = ", ".join(
        f"`{_escape_md(k, max_len=32)}`: {v}" for k, v in sorted(by_type.items())
    )
    lines.extend(
        [
            f"Record counts by type: {summary_bits}",
            "",
            "| Ticket | Type | Target | Extracted Fields |",
            "|---|---|---|---|",
        ]
    )
    for rec in scoped_records:
        kv_pairs = ", ".join(
            f"{_escape_md(k, max_len=40)}={_escape_md(v, max_len=120)}"
            for k, v in sorted(rec["data"].items())
        )
        lines.append(
            f"| `{rec['task_hash'][:12]}` "
            f"| `{_escape_md(rec['record_type'], max_len=32)}` "
            f"| `{_escape_md(rec['target'], max_len=96)}` "
            f"| {kv_pairs or '-'} |"
        )
    return lines


def _render_out_of_scope_discoveries(
    discoveries: list[dict[str, str]] | None,
) -> list[str]:
    """Report-only section: recon hosts the ScopeChecker refused (ISSUE-059).

    These hosts were never proposed, queued, or executed. Passing None means
    "discovery data not requested" and renders no section (backward compat);
    an empty list renders an explicit empty section.
    """
    if discoveries is None:
        return []
    lines = ["", "## 4. Recon Discoveries Outside Authorized Scope (Report-Only)", ""]
    if not discoveries:
        lines.append("_No out-of-scope recon discoveries recorded._")
        return lines
    lines.extend(
        [
            "These hosts were found by recon tooling but refused by the Rust "
            "ScopeChecker. They were never proposed, queued, or executed. "
            "Authorizing them requires an explicit operator edit to "
            "config/scope.yaml (Tier 2 scope-expansion tickets are not implemented).",
            "",
            "| Host | Source Task | Refusal Reason |",
            "|---|---|---|",
        ]
    )
    for e in discoveries:
        lines.append(
            f"| `{_escape_md(e['host'], max_len=120)}` "
            f"| `{_escape_md(e['task_hash'][:16], max_len=16)}...` "
            f"| {_escape_md(e['reason'], max_len=120)} |"
        )
    return lines


def generate_engagement_report(
    audit_path: str | Path,
    db_path: str | Path,
    *,
    engagement: str | None = None,
    min_seq: int | None = None,
    generated_at: datetime | None = None,
    out_of_scope_discoveries: list[dict[str, str]] | None = None,
) -> str:
    """Verify the audit chain and render a deterministic Markdown report."""
    audit = AuditChain(audit_path)
    try:
        ok, bad_seq = audit.verify(min_seq=min_seq)
    except AuditChainError as exc:
        raise ReportError(f"audit chain unreadable: {exc}") from exc
    if not ok:
        raise ReportError(
            f"refusing to generate report: audit chain {audit.path} tampered/truncated "
            f"at seq {bad_seq}"
        )

    audit_records = audit.records()
    head_hash = audit.last_hash()
    tickets, refusals = _collect_audit_index(audit_records, engagement)

    try:
        store = WicketStore(db_path)
    except StorageError as exc:
        raise ReportError(f"cannot open database {db_path}: {exc}") from exc

    try:
        all_execs = {row["task_hash"]: row for row in store.executions()}
        all_records = store.records()
        session = store.load_session(engagement) if engagement else None
    finally:
        store.close()

    joined_execs = [
        (th, tickets.get(th, {}), ex)
        for th, ex in sorted(all_execs.items(), key=lambda kv: kv[1]["executed_ts"])
        if th in tickets or engagement is None
    ]
    joined_hashes = {th for th, _, _ in joined_execs}
    scoped_records = [r for r in all_records if r["task_hash"] in joined_hashes]

    lines = _render_summary(
        now=generated_at or datetime.now(timezone.utc),
        title_eng=engagement if engagement is not None else "all engagements",
        event_count=len(audit_records),
        head_hash=head_hash,
        tickets=tickets,
        executed_count=len(joined_execs),
        findings_count=len(scoped_records),
        refusals=refusals,
        session=session,
    )
    lines.extend(_render_operations(joined_execs))
    lines.extend(_render_findings(scoped_records))
    lines.extend(_render_out_of_scope_discoveries(out_of_scope_discoveries))
    lines.append("")
    return "\n".join(lines)
