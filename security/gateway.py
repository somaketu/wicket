"""The approval gateway: the single choke point between proposal and execution.

Flow (spec section 3):
1. ToolRequest arrives from an agent (UNTRUSTED input).
2. Scope check     - Rust engine, refuse-by-default.
3. Risk classify   - deterministic rules (security/risk.py); the model's
                     claimed risk is ignored.
4. Policy check    - YAML policy: adapter enabled? risk ceiling? denied
                     arg patterns? justification present?
5. Task hash       - Rust canonical hash over (adapter, target, args,
                     risk). The approval will be bound to EXACTLY this.
6. Ticket queued   - audit event "proposed"; the human decides.
7. approve/reject  - operator decision, audited. Approval expires after
                     policy.approval_ttl_s.
8. verify_for_execution - Phase 4 adapters MUST call this right before
                     running. It recomputes the hash from the actual
                     parameters: any drift (different args, different
                     risk) voids the approval. Single-use: once marked
                     executed, the ticket cannot be re-run, and a
                     duplicate proposal can never reset it (ISSUE-024).

Tickets are rebuilt from the audit log on startup, so an approval granted in
one process is honored (or expired) in the next.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timezone

from wicket_scope import ScopeChecker
from wicket_scope import task_hash as canonical_hash

from security.audit import AuditChain
from security.policy import PolicyConfig, check_request
from security.risk import classify
from security.schemas import (
    ApprovalTicket,
    GatewayVerdict,
    RiskAssessment,
    TicketState,
    ToolRequest,
)

LOGGER = logging.getLogger(__name__)


class GatewayError(Exception):
    """Base class for gateway failures."""


class ApprovalError(GatewayError):
    """The referenced ticket cannot be approved/used in its current state."""


class ApprovalBindingError(GatewayError):
    """Execution-time parameters do not match the approved binding."""


class ApprovalGateway:
    def __init__(
        self,
        scope: ScopeChecker,
        policy: PolicyConfig,
        audit: AuditChain,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.scope = scope
        self.policy = policy
        self.audit = audit
        self._clock = clock or _default_clock
        self._tickets: dict[str, dict] = {}
        self._replay()

    # -- public API --------------------------------------------------------

    def submit(self, request: ToolRequest) -> GatewayVerdict:
        """Run the full validation pipeline for one proposal."""
        # 1. scope (Rust, refuse-by-default; raises only on broken config)
        decision = self.scope.check_host(request.target)
        if not decision["allowed"]:
            self.audit.append(
                _event("scope_refused", request, reason=decision["reason"])
            )
            return GatewayVerdict(allowed=False, stage="scope", reasons=[decision["reason"]])

        # 2. risk (deterministic; model's claim ignored)
        risk = classify(request)

        # 3. policy
        violations = check_request(request, risk, self.policy)
        if violations:
            reasons = [f"{v.rule}: {v.detail}" for v in violations]
            self.audit.append(_event("policy_refused", request, reasons="; ".join(reasons)))
            return GatewayVerdict(allowed=False, stage="policy", reasons=reasons)

        # 4. canonical binding hash (Rust)
        h = canonical_hash(request.adapter, request.target, request.args, risk.level.value)

        # 5. queue for the human -- NEVER overwrite an existing ticket.
        # Resubmitting the identical request must not reset a terminal state:
        # doing so once resurrected EXECUTED tickets (single-use seal broken)
        # and silently voided human APPROVALs (ISSUE-024).
        existing = self._tickets.get(h)
        if existing is not None:
            state = existing["state"]
            self.audit.append(
                _event(
                    "duplicate_proposed",
                    request,
                    task_hash=h,
                    existing_state=state.value,
                )
            )
            LOGGER.info(
                "duplicate proposal for %s (ticket already %s)", h[:12], state.value
            )
            if state is TicketState.AWAITING_APPROVAL:
                return GatewayVerdict(
                    allowed=True,
                    stage="queued",
                    ticket=self._ticket_model(h),
                    duplicate=True,
                )
            return GatewayVerdict(
                allowed=False,
                stage="duplicate",
                reasons=[f"identical request already {state.value}"],
            )

        self._tickets[h] = {
            "request": request,
            "risk": risk,
            "state": TicketState.AWAITING_APPROVAL,
            "created_ts": self._clock(),
        }
        self.audit.append(
            _event("proposed", request, task_hash=h, risk=risk.level.value)
        )
        LOGGER.info(
            "ticket %s queued (%s %s, risk=%s)",
            h[:12],
            request.adapter,
            request.target,
            risk.level.value,
        )
        return GatewayVerdict(allowed=True, stage="queued", ticket=self._ticket_model(h))

    def approve(self, task_hash: str, approver: str = "operator") -> dict:
        ticket = self._live_ticket(task_hash, expecting=TicketState.AWAITING_APPROVAL)
        ticket["state"] = TicketState.APPROVED
        ticket["decided_ts"] = self._clock()
        ticket["approver"] = approver
        self.audit.append(
            _event(
                "approved",
                ticket["request"],
                task_hash=task_hash,
                approver=approver,
            )
        )
        LOGGER.info("ticket %s approved by %s", task_hash[:12], approver)
        return ticket

    def reject(self, task_hash: str, reason: str) -> dict:
        ticket = self._live_ticket(task_hash, expecting=TicketState.AWAITING_APPROVAL)
        ticket["state"] = TicketState.REJECTED
        ticket["decided_ts"] = self._clock()
        ticket["rejection_reason"] = reason
        self.audit.append(
            _event("rejected", ticket["request"], task_hash=task_hash, reason=reason)
        )
        LOGGER.info("ticket %s rejected: %s", task_hash[:12], reason)
        return ticket

    def verify_for_execution(
        self,
        task_hash: str,
        adapter: str,
        target: str,
        args: dict,
        risk: str,
    ) -> None:
        """Final gate, called by Phase 4 adapters immediately before running.

        Raises ApprovalBindingError if anything drifted between approval and
        execution; ApprovalError if the ticket is not in an approved state,
        has already executed, or has expired.
        """
        ticket = self._tickets.get(task_hash)
        if ticket is None:
            raise ApprovalError(f"unknown task hash {task_hash[:12]}...")
        state = ticket["state"]
        if state is not TicketState.APPROVED:
            raise ApprovalError(
                f"ticket {task_hash[:12]}... is {ticket['state'].value}, not approved"
            )
        if self._clock() - ticket["decided_ts"] > self.policy.approval_ttl_s:
            ticket["state"] = TicketState.EXPIRED
            self.audit.append(_event("expired", ticket["request"], task_hash=task_hash))
            raise ApprovalError(
                f"ticket {task_hash[:12]}... expired after "
                f"{self.policy.approval_ttl_s}s: re-propose and re-approve"
            )

        # Binding check: recompute the hash from ACTUAL execution parameters.
        actual = canonical_hash(adapter, target, args, risk)
        if actual != task_hash:
            self.audit.append(
                _event(
                    "binding_mismatch",
                    ticket["request"],
                    task_hash=task_hash,
                    actual_hash=actual,
                )
            )
            raise ApprovalBindingError(
                f"execution parameters differ from the approved binding "
                f"(expected {task_hash[:12]}..., got {actual[:12]}...): approval voided"
            )

    def mark_executed(self, task_hash: str) -> dict:
        """Transition an APPROVED ticket to EXECUTED (single-use enforcement)."""
        ticket = self._live_ticket(task_hash, expecting=TicketState.APPROVED)
        ticket["state"] = TicketState.EXECUTED
        ticket["executed_ts"] = self._clock()
        self.audit.append(_event("executed", ticket["request"], task_hash=task_hash))
        LOGGER.info("ticket %s marked executed", task_hash[:12])
        return ticket

    def record_agent_rejection(
        self,
        specialist: str,
        engagement: str,
        stage: str,
        error: str,
        raw_excerpt: str = "",
    ) -> None:
        """Audit a pre-gateway agent failure (parse error or invalid ToolRequest).

        Truncates `error` and `raw_excerpt` so an adversarial or broken model
        cannot bloat the append-only audit chain (retires PHASE5 limitation 3).
        """
        self.audit.append(
            {
                "type": "agent_rejected",
                "specialist": specialist,
                "engagement": engagement,
                "stage": stage,
                "error": error[:400],
                "raw_excerpt": raw_excerpt[:256],
            }
        )
        LOGGER.warning(
            "agent rejection recorded (%s/%s at %s): %s",
            specialist,
            engagement,
            stage,
            error[:120],
        )
    # -- Phase 6: delivery provenance (audit-chain backed) ------------------

    def record_results_delivered(
        self,
        specialist: str,
        engagement: str,
        task_hashes: list[str],
        step_count: int = 0,
    ) -> None:
        """Record that stored execution results were shown to the specialist.

        Delivery state lives in the tamper-evident audit chain, not in
        SQLite: it survives a swapped or rebuilt wicket.db and is
        replay-safe, because _replay() ignores this plural-keyed event type
        (no task_hash top-level key, no ticket mutation possible).
        """
        hashes = sorted({h.strip() for h in task_hashes if h and h.strip()})[:64]
        if not hashes:
            return
        self.audit.append(
            {
                "type": "results_delivered",
                "specialist": specialist,
                "engagement": engagement,
                "task_hashes": hashes,
                "step_count": step_count,
            }
        )
        LOGGER.info(
            "results delivered for %d ticket(s) to %s (engagement %s)",
            len(hashes),
            specialist,
            engagement,
        )

    def delivered_results(self, engagement: str) -> set[str]:
        """Task hashes whose stored results were already shown to the model."""
        delivered: set[str] = set()
        for rec in self.audit.records():
            ev = rec.get("event", {})
            if (
                ev.get("type") == "results_delivered"
                and ev.get("engagement") == engagement
            ):
                delivered.update(ev.get("task_hashes", []))
        return delivered

    def pending_result_hashes(self, engagement: str) -> list[str]:
        """EXECUTED tickets for this engagement whose results are still pending.

        Single source of truth for feedback delivery: computed from the
        audit chain alone, so a stale or blank sessions.delivered_json can
        neither cause re-injection nor suppress delivery.
        """
        executed = {
            t.task_hash
            for t in self.tickets()
            if t.state.value == "executed" and t.request.engagement == engagement
        }
        return sorted(executed - self.delivered_results(engagement))


    # -- internals ---------------------------------------------------------

    def tickets(self) -> list[ApprovalTicket]:
        """Public read-only view of all tickets (PHASE2 limitation 5 retired)."""
        return [
            self._ticket_model(h).model_copy(deep=True)
            for h in sorted(self._tickets)
        ]

    def find_ticket(self, hash_prefix: str) -> ApprovalTicket:
        """Resolve a hash prefix to exactly one ticket view (deep copy)."""
        matches = [h for h in sorted(self._tickets) if h.startswith(hash_prefix)]
        if not matches:
            raise ApprovalError(f"no ticket matches hash prefix {hash_prefix!r}")
        if len(matches) > 1:
            raise ApprovalError(
                f"hash prefix {hash_prefix!r} is ambiguous ({len(matches)} tickets)"
            )
        return self._ticket_model(matches[0]).model_copy(deep=True)

    def _ticket_model(self, task_hash: str) -> ApprovalTicket:
        """Public (Pydantic) view of an internal ticket for display/CLI."""
        t = self._tickets[task_hash]
        return ApprovalTicket(
            task_hash=task_hash,
            request=t["request"],
            risk=t["risk"],
            state=t["state"],
            created_at=_to_datetime(t.get("created_ts")),
            decided_at=_to_datetime(t.get("decided_ts")),
            decided_by=t.get("approver"),
            rejection_reason=t.get("rejection_reason"),
        )

    def _live_ticket(self, task_hash: str, expecting: TicketState) -> dict:
        ticket = self._tickets.get(task_hash)
        if ticket is None:
            raise ApprovalError(f"unknown task hash {task_hash[:12]}...")
        if ticket["state"] is not expecting:
            raise ApprovalError(
                f"ticket {task_hash[:12]}... is {ticket['state'].value}, "
                f"expected {expecting.value}"
            )
        return ticket

    def _replay(self) -> None:
        """Rebuild tickets from the audit log (proposed/approved/rejected/executed).

        Fail closed: if the chain is broken OR any 'proposed' event's request
        no longer hashes to its recorded task_hash, the log has been tampered
        with and this gateway refuses to operate at all.
        """
        ok, bad_seq = self.audit.verify()
        if not ok:
            raise GatewayError(
                f"audit log integrity failure at seq {bad_seq}: refusing to "
                f"operate on a tampered audit trail"
            )
        for rec in self.audit.records():
            ev = rec.get("event", {})
            etype = ev.get("type")
            h = ev.get("task_hash")
            if not h:
                continue
            if etype == "proposed":
                request = ToolRequest.model_validate(ev["request"])
                replayed = canonical_hash(
                    request.adapter, request.target, request.args, ev["risk"]
                )
                if replayed != h:
                    raise GatewayError(
                        f"audit log event seq {rec.get('seq')} claims task_hash "
                        f"{h[:12]}... but its request hashes to {replayed[:12]}...: "
                        f"refusing to operate on a tampered audit trail"
                    )
                self._tickets[h] = {
                    "request": request,
                    "risk": RiskAssessment(level=ev["risk"], reasons=["replayed"]),
                    "state": TicketState.AWAITING_APPROVAL,
                    "created_ts": rec.get("ts", 0.0),
                }
            elif etype == "approved" and h in self._tickets:
                self._tickets[h]["state"] = TicketState.APPROVED
                self._tickets[h]["decided_ts"] = rec.get("ts", self._clock())
                self._tickets[h]["approver"] = ev.get("approver", "operator")
            elif etype == "rejected" and h in self._tickets:
                self._tickets[h]["state"] = TicketState.REJECTED
                self._tickets[h]["decided_ts"] = rec.get("ts", self._clock())
                self._tickets[h]["rejection_reason"] = ev.get("reason", "")
            elif etype == "executed" and h in self._tickets:
                self._tickets[h]["state"] = TicketState.EXECUTED
                self._tickets[h]["executed_ts"] = rec.get("ts", self._clock())


def _to_datetime(ts: float | None) -> datetime | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc)


def _default_clock() -> float:
    import time

    return time.time()


def _event(etype: str, request: ToolRequest, **extra) -> dict:
    ev: dict = {
        "type": etype,
        "adapter": request.adapter,
        "target": request.target,
        "request": request.model_dump(mode="json"),
    }
    ev.update(extra)
    return ev
