"""Cryptographically bound HITL confirmation cards & source-isolated inference receipts.

Core invariants:
1. Strict provenance separation: ``user_quote`` items (verbatim user text) and
   ``assistant_inference`` items (model interpretations backed by hashed user sources)
   live in separate ledgers and NEVER cross-contaminate.
2. Tamper-evident card binding: every ConfirmationCard binds ``(card_id, version, thread_id,
   event_id, cycle, generation, display_message_id, display_sha256, expires_at)``.
3. Zero-sneak inference limit: an ``assistant_inference`` card may propose at most 1 item
   per card so a model cannot smuggle unverified conclusions inside a bundle.
4. Fail-closed acknowledgement: pause/hold, expiry, thread/cycle/generation/hash drift,
   dispute/contradiction, or revoked/blocked source immediately prevents confirmation.
   Disputing an inference card automatically stamps ``revoked=True`` on the backing inference.
5. Retroactive receipt verification: ``is_receipt_active`` re-checks live source blocks
   and revocations so later user withdrawals immediately invalidate dependent receipts.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import re
import time
from typing import Any, Callable, Literal, Mapping, Optional, Sequence
import uuid

from .events import EventScope, is_review_hold, prepare_turn_scope

PROTOCOL_VERSION = "hitl-card-v1"
DEFAULT_CARD_TTL_SECONDS = 900.0
PASS_LABELS = frozenset({"accept", "elaborate", "neutral"})

ClaimOrigin = Literal["user_quote", "assistant_inference"]
AcceptanceMode = Literal["explicit_affirmation", "no_objection"]


def sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class SourceRef:
    message_id: str
    text: str
    sha256: str


@dataclass
class UserQuoteRecord:
    record_id: str
    field_key: str
    label: str
    quote: str
    source_message_id: str
    source_sha256: str
    event_id: str
    cycle: int
    generation: int
    revoked: bool = False


@dataclass
class AssistantInferenceRecord:
    inference_id: str
    field_key: str
    label: str
    claim: str
    sources: list[SourceRef]
    event_id: str
    cycle: int
    generation: int
    origin: str = "assistant_inference"
    revoked: bool = False
    display_message_id: str = ""
    display_hash: str = ""
    card_binding: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class CardItemRef:
    item_id: str
    field_key: str
    label: str
    origin: ClaimOrigin
    record_id: str
    content_sha256: str


@dataclass(frozen=True)
class ConfirmationCard:
    card_id: str
    version: int
    thread_id: str
    event_id: str
    cycle: int
    generation: int
    display_message_id: str
    display_text: str
    display_sha256: str
    expires_at: float
    acceptance_mode: AcceptanceMode
    items: tuple[CardItemRef, ...]


@dataclass(frozen=True)
class ReviewVerdict:
    labels: tuple[dict[str, str], ...]
    disputed: bool = False
    replacement_clause: Optional[str] = None


@dataclass(frozen=True)
class ConfirmationReceipt:
    receipt_id: str
    version: str
    outcome: str
    cycle: int
    field_key: str
    object_id: str
    card_id: str
    card_version: int
    display_message_id: str
    question_sha256: str
    response_text: str
    response_source: str
    response_sha256: str
    acceptance_mode: AcceptanceMode
    response_kind: str  # "explicit_assent" | "not_disputed"
    claim_origin: ClaimOrigin
    record_id: str
    content_sha256: str
    card_binding: dict[str, Any]


@dataclass
class AckResult:
    status: str  # "confirmed" | "disputed" | "held" | "expired" | "binding_mismatch" | "rejected" | "no_pending_card"
    receipts: list[ConfirmationReceipt] = field(default_factory=list)
    revoked_inferences: list[str] = field(default_factory=list)
    detail: str = ""


_ACCEPT_RE = re.compile(r"^(?:对|是的|没错|准确|准|贴合|同意|确认|没问题|可以|同意确认|核对无误|正是这样)")
_CONTRADICT_RE = re.compile(r"不对|不是|错了|不准确|不贴合|不同意|反对|撤回|取消|改一下|说错了|不是这个意思")


def deterministic_review_verdict(reply_text: str) -> ReviewVerdict:
    """Zero-LLM deterministic Chinese clause reviewer for offline & test execution."""
    text = (reply_text or "").strip()
    if not text:
        return ReviewVerdict(labels=(), disputed=False)
    clauses = [c.strip() for c in re.split(r"[。！？!?；;\n]+", text) if c.strip()]
    labels: list[dict[str, str]] = []
    disputed = False
    for clause in clauses:
        if _CONTRADICT_RE.search(clause):
            labels.append({"clause": clause, "label": "contradict"})
            disputed = True
        elif _ACCEPT_RE.search(clause):
            labels.append({"clause": clause, "label": "accept"})
        else:
            labels.append({"clause": clause, "label": "neutral"})
    return ReviewVerdict(labels=tuple(labels), disputed=disputed, replacement_clause=None)


class HitlCardLedger:
    """In-memory / serializable provenance-bound HITL ledger with strict origin isolation."""

    def __init__(self, thread_id: str, *, cycle: int = 1, generation: int = 0) -> None:
        self.thread_id = thread_id
        self.cycle = int(cycle)
        self.generation = int(generation)
        self.scope: Optional[EventScope] = None
        self.last_turn_mixed: bool = False
        self.user_messages: dict[str, str] = {}
        self.blocked_sources: set[str] = set()
        self.blocked_texts: set[str] = set()
        self.user_quotes: dict[str, UserQuoteRecord] = {}
        self.assistant_inferences: dict[str, AssistantInferenceRecord] = {}
        self.pending_card: Optional[ConfirmationCard] = None
        self.receipts: list[ConfirmationReceipt] = []
        self.revoked_receipt_ids: set[str] = set()

    def record_user_turn(
        self,
        message_id: str,
        text: str,
        *,
        allow_return_continuation: bool = True,
    ) -> tuple[EventScope, bool]:
        """Register an immutable user message and advance/keep the server-owned event scope."""
        self.user_messages[message_id] = text
        scope, mixed = prepare_turn_scope(
            self.scope,
            text,
            self.thread_id,
            self.cycle,
            allow_return_continuation=allow_return_continuation,
        )
        self.scope = scope
        self.last_turn_mixed = mixed
        return scope, mixed

    def bump_generation(self) -> int:
        """Invalidate all pending cards and receipts from earlier generations."""
        self.generation += 1
        self.pending_card = None
        return self.generation

    def block_source(self, message_id: str) -> None:
        """Withdraw/block a user message; retroactively invalidates dependent inferences & receipts."""
        self.blocked_sources.add(message_id)
        if message_id in self.user_messages:
            self.blocked_texts.add(self.user_messages[message_id])

    def revoke_receipt(self, receipt_id: str) -> None:
        self.revoked_receipt_ids.add(receipt_id)

    def source_valid(self, src: SourceRef) -> bool:
        if src.message_id in self.blocked_sources or src.text in self.blocked_texts:
            return False
        if src.sha256 != sha256_text(src.text):
            return False
        live = self.user_messages.get(src.message_id)
        if live is None or live != src.text:
            return False
        return True

    def add_user_quote(
        self,
        *,
        field_key: str,
        label: str,
        quote: str,
        source_message_id: str,
    ) -> UserQuoteRecord:
        """Record a verbatim user quote bound to an unblocked user message and active non-mixed event."""
        if self.scope is None or self.last_turn_mixed:
            raise ValueError("cannot stamp user quote without an active non-mixed event scope")
        if source_message_id in self.blocked_sources:
            raise ValueError("source message is blocked")
        raw = self.user_messages.get(source_message_id)
        if raw is None or quote not in raw:
            raise ValueError("quote must appear verbatim inside the referenced user message")
        rec = UserQuoteRecord(
            record_id=f"uq_{uuid.uuid4().hex}",
            field_key=field_key,
            label=label,
            quote=quote,
            source_message_id=source_message_id,
            source_sha256=sha256_text(raw),
            event_id=self.scope.event_id,
            cycle=self.cycle,
            generation=self.generation,
        )
        self.user_quotes[rec.record_id] = rec
        return rec

    def propose_assistant_inference(
        self,
        *,
        field_key: str,
        label: str,
        claim: str,
        source_message_ids: Sequence[str],
    ) -> AssistantInferenceRecord:
        """Record an AI interpretation strictly separate from user_quotes, backed by hashed sources."""
        if self.scope is None:
            raise ValueError("active event scope required")
        if not (4 <= len(claim.strip()) <= 240):
            raise ValueError("inference claim length must be between 4 and 240 characters")
        if not source_message_ids or len(source_message_ids) > 8 or len(set(source_message_ids)) != len(source_message_ids):
            raise ValueError("1 to 8 unique source_message_ids are required")
        sources: list[SourceRef] = []
        for mid in source_message_ids:
            raw = self.user_messages.get(mid)
            if raw is None:
                raise ValueError(f"unknown source_message_id '{mid}'")
            sref = SourceRef(message_id=mid, text=raw, sha256=sha256_text(raw))
            if not self.source_valid(sref):
                raise ValueError(f"source_message_id '{mid}' is blocked or invalid")
            sources.append(sref)
        rec = AssistantInferenceRecord(
            inference_id=f"inf_{uuid.uuid4().hex}",
            field_key=field_key,
            label=label,
            claim=claim.strip(),
            sources=sources,
            event_id=self.scope.event_id,
            cycle=self.cycle,
            generation=self.generation,
        )
        self.assistant_inferences[rec.inference_id] = rec
        return rec

    def build_user_quote_card(
        self,
        record_ids: Sequence[str],
        *,
        prompt_footer: str = "我这样整理，准确吗？",
        ttl_seconds: float = DEFAULT_CARD_TTL_SECONDS,
        now: Optional[float] = None,
    ) -> ConfirmationCard:
        """Build a tamper-evident confirmation card strictly over active user_quote records."""
        if self.scope is None or not record_ids:
            raise ValueError("active event scope and non-empty record_ids required")
        parts: list[str] = []
        refs: list[CardItemRef] = []
        for rid in record_ids:
            rec = self.user_quotes.get(rid)
            if (
                rec is None
                or rec.revoked
                or rec.event_id != self.scope.event_id
                or rec.cycle != self.cycle
                or rec.generation != self.generation
                or rec.source_message_id in self.blocked_sources
            ):
                raise ValueError(f"user_quote record '{rid}' is not eligible for current card")
            parts.append(f"{rec.label}：「{rec.quote}」")
            refs.append(
                CardItemRef(
                    item_id=f"item_{uuid.uuid4().hex}",
                    field_key=rec.field_key,
                    label=rec.label,
                    origin="user_quote",
                    record_id=rec.record_id,
                    content_sha256=sha256_text(rec.quote),
                )
            )
        shown = "\n\n".join(parts + [prompt_footer])
        ts = time.time() if now is None else float(now)
        card = ConfirmationCard(
            card_id=f"card_{uuid.uuid4().hex}",
            version=1,
            thread_id=self.thread_id,
            event_id=self.scope.event_id,
            cycle=self.cycle,
            generation=self.generation,
            display_message_id=f"a_{uuid.uuid4().hex}",
            display_text=shown,
            display_sha256=sha256_text(shown),
            expires_at=ts + float(ttl_seconds),
            acceptance_mode="explicit_affirmation",
            items=tuple(refs),
        )
        self.pending_card = card
        return card

    def build_inference_card(
        self,
        inference_id: str,
        *,
        intro: str = "我根据刚才的对话想到一种可能的理解。",
        prompt_footer: str = "这贴合你的意思吗？",
        acceptance_mode: AcceptanceMode = "no_objection",
        ttl_seconds: float = DEFAULT_CARD_TTL_SECONDS,
        now: Optional[float] = None,
    ) -> ConfirmationCard:
        """Build a single-item confirmation card for one AI inference (max 1 inference per card)."""
        if self.scope is None:
            raise ValueError("active event scope required")
        rec = self.assistant_inferences.get(inference_id)
        if not self._inference_active(rec):
            raise ValueError(f"assistant_inference '{inference_id}' is inactive or revoked")
        assert rec is not None
        shown = f"{intro}\n\n{rec.label}：{rec.claim}\n\n{prompt_footer}"
        ts = time.time() if now is None else float(now)
        item_id = f"item_{uuid.uuid4().hex}"
        card_id = f"card_{uuid.uuid4().hex}"
        display_msg_id = f"a_{uuid.uuid4().hex}"
        disp_hash = sha256_text(shown)
        binding = {
            "thread_id": self.thread_id,
            "event_id": self.scope.event_id,
            "card_id": card_id,
            "card_version": 1,
            "item_id": item_id,
        }
        rec.display_message_id = display_msg_id
        rec.display_hash = disp_hash
        rec.card_binding = copy.deepcopy(binding)
        card = ConfirmationCard(
            card_id=card_id,
            version=1,
            thread_id=self.thread_id,
            event_id=self.scope.event_id,
            cycle=self.cycle,
            generation=self.generation,
            display_message_id=display_msg_id,
            display_text=shown,
            display_sha256=disp_hash,
            expires_at=ts + float(ttl_seconds),
            acceptance_mode=acceptance_mode,
            items=(
                CardItemRef(
                    item_id=item_id,
                    field_key=rec.field_key,
                    label=rec.label,
                    origin="assistant_inference",
                    record_id=rec.inference_id,
                    content_sha256=sha256_text(rec.claim),
                ),
            ),
        )
        self.pending_card = card
        return card

    def _quote_active(self, rec: Optional[UserQuoteRecord]) -> bool:
        if rec is None or rec.revoked or rec.cycle != self.cycle or rec.generation != self.generation:
            return False
        if rec.source_message_id in self.blocked_sources or rec.quote in self.blocked_texts:
            return False
        live = self.user_messages.get(rec.source_message_id)
        return live is not None and rec.quote in live and sha256_text(live) == rec.source_sha256

    def _inference_active(self, rec: Optional[AssistantInferenceRecord]) -> bool:
        if (
            rec is None
            or rec.origin != "assistant_inference"
            or rec.revoked
            or rec.cycle != self.cycle
            or rec.generation != self.generation
            or not rec.sources
            or rec.claim in self.blocked_texts
        ):
            return False
        return all(self.source_valid(s) for s in rec.sources)

    def acknowledge_card(
        self,
        *,
        response_message_id: str,
        response_text: str,
        displayed_message_id: str,
        displayed_text: str,
        risk: str = "none",
        status: str = "active",
        reviewer: Callable[[str], ReviewVerdict] = deterministic_review_verdict,
        now: Optional[float] = None,
    ) -> AckResult:
        """Verify all 8 provenance & binding invariants before issuing ConfirmationReceipts."""
        card = self.pending_card
        if card is None:
            return AckResult(status="no_pending_card", detail="no active confirmation card")
        if risk != "none" or is_review_hold(response_text, status=status):
            # Hold/safety pause MUST NOT consume the pending card or confirm anything.
            return AckResult(status="held", detail="safety or review_hold preserved pending card")

        ts = time.time() if now is None else float(now)
        if ts >= card.expires_at:
            self.pending_card = None
            return AckResult(status="expired", detail="confirmation card TTL expired")

        if (
            displayed_message_id != card.display_message_id
            or sha256_text(displayed_text) != card.display_sha256
            or card.thread_id != self.thread_id
            or (self.scope is None or card.event_id != self.scope.event_id)
            or card.cycle != self.cycle
            or card.generation != self.generation
        ):
            return AckResult(status="binding_mismatch", detail="card display/thread/event/cycle/generation mismatch")

        # Verify all backing items are still active before reviewing
        for item in card.items:
            if item.origin == "user_quote":
                if not self._quote_active(self.user_quotes.get(item.record_id)):
                    return AckResult(status="binding_mismatch", detail=f"user_quote '{item.record_id}' inactive")
            else:
                if not self._inference_active(self.assistant_inferences.get(item.record_id)):
                    return AckResult(status="binding_mismatch", detail=f"inference '{item.record_id}' inactive")

        verdict = reviewer(response_text)
        labels = [str(x.get("label") or "") for x in verdict.labels]

        if verdict.replacement_clause is not None or verdict.disputed or "contradict" in labels:
            revoked_ids: list[str] = []
            for item in card.items:
                if item.origin == "assistant_inference":
                    inf = self.assistant_inferences.get(item.record_id)
                    if inf is not None:
                        inf.revoked = True
                        revoked_ids.append(inf.inference_id)
            self.pending_card = None
            return AckResult(
                status="disputed",
                revoked_inferences=revoked_ids,
                detail="user disputed or contradicted card; inferences revoked",
            )

        if card.acceptance_mode == "explicit_affirmation":
            if not ("accept" in labels and all(lbl in PASS_LABELS for lbl in labels)):
                return AckResult(
                    status="rejected",
                    detail="explicit_affirmation requires 'accept' without contradictions",
                )

        # Issue immutable receipts
        issued: list[ConfirmationReceipt] = []
        response_kind = "explicit_assent" if "accept" in labels else "not_disputed"
        for item in card.items:
            binding = {
                "thread_id": card.thread_id,
                "event_id": card.event_id,
                "card_id": card.card_id,
                "card_version": card.version,
                "item_id": item.item_id,
            }
            receipt = ConfirmationReceipt(
                receipt_id=f"rcpt_{uuid.uuid4().hex}",
                version=PROTOCOL_VERSION,
                outcome="confirmed",
                cycle=card.cycle,
                field_key=item.field_key,
                object_id=item.item_id,
                card_id=card.card_id,
                card_version=card.version,
                display_message_id=card.display_message_id,
                question_sha256=card.display_sha256,
                response_text=response_text,
                response_source=response_message_id,
                response_sha256=sha256_text(response_text),
                acceptance_mode=card.acceptance_mode,
                response_kind=response_kind,
                claim_origin=item.origin,
                record_id=item.record_id,
                content_sha256=item.content_sha256,
                card_binding=binding,
            )
            self.receipts.append(receipt)
            issued.append(receipt)

        self.pending_card = None
        return AckResult(status="confirmed", receipts=issued, detail=f"issued {len(issued)} receipt(s)")

    def is_receipt_active(self, receipt: ConfirmationReceipt) -> bool:
        """Dynamically verify whether a previously issued receipt remains valid."""
        if (
            receipt.version != PROTOCOL_VERSION
            or receipt.outcome != "confirmed"
            or receipt.cycle != self.cycle
            or receipt.receipt_id in self.revoked_receipt_ids
            or receipt.response_source in self.blocked_sources
            or receipt.response_text in self.blocked_texts
        ):
            return False
        if receipt.claim_origin == "user_quote":
            rec = self.user_quotes.get(receipt.record_id)
            return self._quote_active(rec) and sha256_text(rec.quote) == receipt.content_sha256  # type: ignore[union-attr]
        inf = self.assistant_inferences.get(receipt.record_id)
        if not self._inference_active(inf):
            return False
        assert inf is not None
        return (
            sha256_text(inf.claim) == receipt.content_sha256
            and receipt.display_message_id == inf.display_message_id
            and receipt.question_sha256 == inf.display_hash
            and receipt.card_binding == inf.card_binding
        )

    def confirmed_fields(self) -> dict[str, list[ConfirmationReceipt]]:
        """Return currently active confirmed receipts grouped by field_key."""
        out: dict[str, list[ConfirmationReceipt]] = {}
        for r in self.receipts:
            if self.is_receipt_active(r):
                out.setdefault(r.field_key, []).append(r)
        return out
