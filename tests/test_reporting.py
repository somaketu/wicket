"""Phase 8 acceptance tests: deterministic Markdown engagement reporting."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.cli import main
from integrations.schemas import ExecutionResult, NormalizedRecord
from reporting.markdown import ReportError, generate_engagement_report
from security.audit import AuditChain
from security.gateway import ApprovalGateway
from storage.db import WicketStore
from tests.conftest import make_request, make_scope


def _seed_engagement(tmp_path: Path, clock, policy):
    audit_path = tmp_path / "audit.jsonl"
    db_path = tmp_path / "wicket.db"
    audit = AuditChain(audit_path, clock=clock)
    gw = ApprovalGateway(make_scope(), policy, audit, clock=clock)
    store = WicketStore(db_path)

    # Engagement A: proposed -> approved -> executed with untrusted banner output
    v1 = gw.submit(
        make_request(
            adapter="httpx",
            target="lab01.example.local",
            args={"ports": [80]},
            justification="probe HTTP title on lab01",
            engagement="eng-alpha",
        )
    )
    h1 = v1.ticket.task_hash
    gw.approve(h1, approver="alice")
    gw.mark_executed(h1)

    sha = "a" * 64
    res = ExecutionResult(
        task_hash=h1,
        adapter="httpx",
        target="lab01.example.local",
        argv=["httpx", "-u", "http://lab01.example.local:80"],
        exit_code=0,
        duration_s=0.42,
        raw_sha256=sha,
        truncated=False,
        raw_excerpt="HTTP/1.1 200 OK",
        stderr_excerpt="",
        records=[
            NormalizedRecord(
                adapter="httpx",
                target="lab01.example.local",
                record_type="http_service",
                data={
                    "status": 200,
                    "title": "Welcome | [Evil](https://evil.test) <script>alert(1)</script>",
                },
            )
        ],
    )
    store.insert_execution(res, args={"ports": [80]}, risk="low")
    store.save_session(
        engagement="eng-alpha",
        specialist="recon",
        goal="enumerate lab01 HTTP surface",
        status="done",
        transcript=[],
        steps=[],
        delivered=[h1],
    )

    # Engagement B: separate engagement + out-of-scope refusal
    v2 = gw.submit(
        make_request(
            adapter="dnsx",
            target="lab01.example.local",
            args={"type": "A"},
            justification="other engagement ticket",
            engagement="eng-beta",
        )
    )
    gw.reject(v2.ticket.task_hash, reason="not needed")
    gw.submit(make_request(target="8.8.8.8", engagement="eng-alpha"))

    store.close()
    return audit_path, db_path, h1, sha


def test_generate_report_joins_provenance_and_escapes_untrusted_output(
    tmp_path, clock, policy
):
    audit_path, db_path, h1, sha = _seed_engagement(tmp_path, clock, policy)
    md = generate_engagement_report(
        audit_path,
        db_path,
        engagement="eng-alpha",
        generated_at=datetime(2026, 12, 13, 21, 0, tzinfo=timezone.utc),
    )

    assert "# WICKET Engagement Report — eng-alpha" in md
    assert "`VERIFIED`" in md
    assert f"`{h1[:12]}`" in md
    assert f"`{sha}`" in md
    assert "alice" in md
    assert "scope=1" in md
    # Engagement B ticket must not leak into eng-alpha report
    assert "other engagement ticket" not in md
    # Untrusted Markdown/HTML characters must be escaped
    assert "\\[Evil\\]" in md
    assert "\\<script\\>" in md
    assert "[Evil](https://evil.test)" not in md


def test_generate_report_refuses_tampered_or_truncated_audit_log(
    tmp_path, clock, policy
):
    audit_path, db_path, _, _ = _seed_engagement(tmp_path, clock, policy)

    # Tail-truncate the last line of audit.jsonl
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    audit_path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")

    with pytest.raises(ReportError, match="tampered/truncated"):
        generate_engagement_report(audit_path, db_path, engagement="eng-alpha")


def test_cli_report_writes_markdown_file_and_fails_closed_on_tamper(
    tmp_path, clock, policy, capsys
):
    audit_path, db_path, h1, _ = _seed_engagement(tmp_path, clock, policy)
    out_file = tmp_path / "reports" / "eng-alpha.md"

    rc = main(
        [
            "report",
            "--engagement",
            "eng-alpha",
            "--audit",
            str(audit_path),
            "--db",
            str(db_path),
            "--out",
            str(out_file),
        ]
    )
    assert rc == 0
    assert out_file.is_file()
    written = out_file.read_text(encoding="utf-8")
    assert f"`{h1[:12]}`" in written

    # Corrupt line 1 of audit.jsonl and verify CLI exits 1 without overwriting
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec["event"]["request"]["target"] = "evil.example.com"
    lines[0] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    rc_bad = main(
        [
            "report",
            "--engagement",
            "eng-alpha",
            "--audit",
            str(audit_path),
            "--db",
            str(db_path),
        ]
    )
    assert rc_bad == 1
    assert "tampered/truncated" in capsys.readouterr().err


def test_escape_md_neutralizes_emphasis_glyphs():
    """ISSUE-058: * and _ from scanner output must not survive as Markdown emphasis."""
    from reporting.markdown import _escape_md

    out = _escape_md("nmap * scan_report_final_v2 _draft_ | [ok]")
    assert "\\*" in out and "\\_" in out
    assert "*" not in out.replace("\\*", "")
    assert "_" not in out.replace("\\_", "")
    assert "|" not in out.replace("\\|", "")
    assert "[" not in out.replace("\\[", "")
