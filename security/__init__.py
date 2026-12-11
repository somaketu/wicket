"""WICKET security layer (Phase 2): the human-approval gateway.

Everything in this package sits BETWEEN the model and any execution:

    model proposal -> scope check (Rust) -> risk classify -> policy check
        -> AWAITING_APPROVAL -> human approves/rejects -> audit chain entry
        -> verify_for_execution (Phase 4 adapters call this)

All decisions are deterministic Python/Rust - the LLM never validates
anything, it only proposes. See docs/PHASE2.md.
"""

from security.audit import AuditChain
from security.gateway import ApprovalGateway, GatewayError

__all__ = ["ApprovalGateway", "AuditChain", "GatewayError"]
