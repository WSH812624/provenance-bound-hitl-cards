"""Native openJiuwen AgentRail managing server-owned event scopes & HITL confirmation cards."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any, Callable, Optional
import uuid

from .protocol import (
    HitlCardLedger,
    ReviewVerdict,
    deterministic_review_verdict,
)

try:
    from openjiuwen.core.single_agent.rail.base import AgentCallbackContext, AgentRail
except Exception:  # pragma: no cover - standalone fallback
    AgentCallbackContext = Any  # type: ignore[misc,assignment]

    class AgentRail:  # type: ignore[no-redef]
        priority: int = 100

        def init(self, agent: Any) -> None:
            del agent

        def uninit(self, agent: Any) -> None:
            del agent


class ProvenanceBoundHitlCardRail(AgentRail):
    """Zero-argument openJiuwen AgentRail for event-bound HITL confirmation cards & receipts."""

    priority: int = 20

    def __init__(
        self,
        *,
        default_thread_id: str = "default",
        reviewer: Callable[[str], ReviewVerdict] = deterministic_review_verdict,
    ) -> None:
        super().__init__()
        self.default_thread_id = default_thread_id
        self.reviewer = reviewer
        self._ledgers: dict[str, HitlCardLedger] = {}

    def ledger_for(self, thread_id: str) -> HitlCardLedger:
        if thread_id not in self._ledgers:
            self._ledgers[thread_id] = HitlCardLedger(thread_id)
        return self._ledgers[thread_id]

    async def before_invoke(self, ctx: AgentCallbackContext) -> None:
        inputs = getattr(ctx, "inputs", None)
        query = str((inputs.get("query") if isinstance(inputs, dict) else getattr(inputs, "query", "")) or "")
        extra = getattr(ctx, "extra", None)
        thread_id = str((extra or {}).get("thread_id") or self.default_thread_id)
        message_id = str((extra or {}).get("message_id") or f"u_{uuid.uuid4().hex}")
        risk = str((extra or {}).get("risk") or "none")
        status = str((extra or {}).get("status") or "active")

        ledger = self.ledger_for(thread_id)
        scope, mixed = ledger.record_user_turn(message_id, query)

        ack_payload: Optional[dict[str, Any]] = None
        if ledger.pending_card is not None:
            displayed_id = str((extra or {}).get("displayed_message_id") or ledger.pending_card.display_message_id)
            displayed_text = str((extra or {}).get("displayed_text") or ledger.pending_card.display_text)
            ack = ledger.acknowledge_card(
                response_message_id=message_id,
                response_text=query,
                displayed_message_id=displayed_id,
                displayed_text=displayed_text,
                risk=risk,
                status=status,
                reviewer=self.reviewer,
            )
            ack_payload = {
                "status": ack.status,
                "receipts": [asdict(r) for r in ack.receipts],
                "revoked_inferences": list(ack.revoked_inferences),
                "detail": ack.detail,
            }

        if isinstance(extra, dict):
            extra["hitl_event_scope"] = scope.to_dict()
            extra["hitl_mixed_event"] = mixed
            extra["hitl_message_id"] = message_id
            extra["hitl_ack_result"] = ack_payload
            extra["hitl_confirmed_fields"] = sorted(ledger.confirmed_fields())

    async def after_invoke(self, ctx: AgentCallbackContext) -> None:
        extra = getattr(ctx, "extra", None)
        if not isinstance(extra, dict):
            return
        thread_id = str(extra.get("thread_id") or self.default_thread_id)
        ledger = self.ledger_for(thread_id)
        proposal = extra.get("hitl_proposal")
        if not isinstance(proposal, dict):
            return
        kind = proposal.get("kind")
        if kind == "user_quote_card" and proposal.get("record_ids"):
            card = ledger.build_user_quote_card(proposal["record_ids"])
            extra["hitl_pending_card"] = asdict(card)
        elif kind == "inference_card" and proposal.get("inference_id"):
            card = ledger.build_inference_card(
                proposal["inference_id"],
                acceptance_mode=proposal.get("acceptance_mode", "no_objection"),
            )
            extra["hitl_pending_card"] = asdict(card)
