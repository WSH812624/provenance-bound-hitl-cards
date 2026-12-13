"""Comprehensive tests for provenance-bound HITL confirmation cards & AgentRail."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hitl_cards import (
    HitlCardLedger,
    ProvenanceBoundHitlCardRail,
    ReviewVerdict,
    detect_event_break,
    is_mixed_event_turn,
)


def test_event_scope_topic_break_and_mixed_event_fail_closed() -> None:
    assert detect_event_break("换个话题聊聊合同违约金吧") is True
    assert is_mixed_event_turn("刚才那份采购合同的交付周期太短了，换个话题我们看另一份租赁合同") is True

    ledger = HitlCardLedger("t1")
    s1, m1 = ledger.record_user_turn("u1", "第一份合同约定验收后15天付款")
    assert m1 is False
    ledger.add_user_quote(field_key="payment", label="付款周期", quote="验收后15天付款", source_message_id="u1")

    # Mixed-event message fails closed: refuses to stamp quotes into active scope
    s2, m2 = ledger.record_user_turn("u2", "前面那份合同先这样吧不聊了，换个话题说新合同违约金比例")
    assert s2.event_id != s1.event_id
    assert m2 is True
    with pytest.raises(ValueError):
        ledger.add_user_quote(field_key="penalty", label="违约金", quote="新合同违约金比例", source_message_id="u2")


def test_strict_origin_isolation_and_explicit_affirmation_vs_silence() -> None:
    ledger = HitlCardLedger("t2")
    ledger.record_user_turn("u1", "我同意把上线窗口定在周六凌晨两点")
    q = ledger.add_user_quote(field_key="window", label="上线窗口", quote="周六凌晨两点", source_message_id="u1")
    card = ledger.build_user_quote_card([q.record_id])

    # Neutral / non-affirmative message MUST NOT confirm a user_quote card (silence != confirmation)
    ledger.record_user_turn("u2", "顺便问一下回滚脚本准备好了吗？")
    rej = ledger.acknowledge_card(
        response_message_id="u2",
        response_text="顺便问一下回滚脚本准备好了吗？",
        displayed_message_id=card.display_message_id,
        displayed_text=card.display_text,
    )
    assert rej.status == "rejected"
    assert ledger.confirmed_fields() == {}
    assert ledger.pending_card is not None  # preserved

    # Explicit affirmation succeeds
    ledger.record_user_turn("u3", "对，确认没问题")
    ok = ledger.acknowledge_card(
        response_message_id="u3",
        response_text="对，确认没问题",
        displayed_message_id=card.display_message_id,
        displayed_text=card.display_text,
    )
    assert ok.status == "confirmed"
    assert len(ok.receipts) == 1
    assert ok.receipts[0].claim_origin == "user_quote"
    assert ok.receipts[0].response_kind == "explicit_assent"
    assert "window" in ledger.confirmed_fields()


def test_tamper_ttl_generation_and_event_drift_bindings() -> None:
    ledger = HitlCardLedger("t3")
    ledger.record_user_turn("u1", "客户要求提供三年质保并免除首年运维费")
    q = ledger.add_user_quote(field_key="warranty", label="质保条款", quote="三年质保", source_message_id="u1")
    card = ledger.build_user_quote_card([q.record_id], ttl_seconds=60.0, now=1000.0)

    # 1. Tampered display text fails closed
    ledger.record_user_turn("u2", "对，同意")
    tampered = ledger.acknowledge_card(
        response_message_id="u2",
        response_text="对，同意",
        displayed_message_id=card.display_message_id,
        displayed_text=card.display_text + "（私自加了一条免责）",
        now=1010.0,
    )
    assert tampered.status == "binding_mismatch"

    # 2. Expired TTL fails closed
    expired = ledger.acknowledge_card(
        response_message_id="u2",
        response_text="对，同意",
        displayed_message_id=card.display_message_id,
        displayed_text=card.display_text,
        now=1061.0,
    )
    assert expired.status == "expired"

    # 3. Generation bump invalidates earlier card
    card2 = ledger.build_user_quote_card([q.record_id], now=1100.0)
    ledger.bump_generation()
    assert ledger.pending_card is None
    assert card2.generation == 0 and ledger.generation == 1


def test_assistant_inference_dispute_revocation_and_retroactive_source_blocking() -> None:
    ledger = HitlCardLedger("t4")
    ledger.record_user_turn("u1", "我最近每次在团队评审前都睡不好，担心方案被打回。")

    inf1 = ledger.propose_assistant_inference(
        field_key="rule",
        label="隐含前提推断",
        claim="似乎觉得只要方案被打回一次就代表能力不行",
        source_message_ids=["u1"],
    )
    # Inference NEVER enters user_quotes ledger
    assert inf1.inference_id not in ledger.user_quotes

    card1 = ledger.build_inference_card(inf1.inference_id, acceptance_mode="no_objection")
    assert len(card1.items) == 1  # max 1 inference per card

    # Disputing automatically marks inference revoked=True
    ledger.record_user_turn("u2", "不是这个意思，我只是怕耽误排期")
    disp = ledger.acknowledge_card(
        response_message_id="u2",
        response_text="不是这个意思，我只是怕耽误排期",
        displayed_message_id=card1.display_message_id,
        displayed_text=card1.display_text,
    )
    assert disp.status == "disputed"
    assert inf1.inference_id in disp.revoked_inferences
    assert ledger.assistant_inferences[inf1.inference_id].revoked is True

    # New inference accepted via no_objection -> then retroactively invalidated when u1 is blocked!
    inf2 = ledger.propose_assistant_inference(
        field_key="rule",
        label="隐含前提推断",
        claim="主要压力来自评审不通过会拖慢整组排期",
        source_message_ids=["u1", "u2"],
    )
    card2 = ledger.build_inference_card(inf2.inference_id, acceptance_mode="no_objection")
    ledger.record_user_turn("u3", "嗯，确实跟排期关系挺大，我们继续看下一步吧")
    ok = ledger.acknowledge_card(
        response_message_id="u3",
        response_text="嗯，确实跟排期关系挺大，我们继续看下一步吧",
        displayed_message_id=card2.display_message_id,
        displayed_text=card2.display_text,
        reviewer=lambda _: ReviewVerdict(labels=({"clause": "嗯", "label": "neutral"},), disputed=False),
    )
    assert ok.status == "confirmed"
    rcpt = ok.receipts[0]
    assert rcpt.claim_origin == "assistant_inference"
    assert rcpt.response_kind == "not_disputed"
    assert ledger.is_receipt_active(rcpt) is True

    # Retroactive source withdrawal invalidates the receipt immediately!
    ledger.block_source("u1")
    assert ledger.is_receipt_active(rcpt) is False
    assert ledger.confirmed_fields() == {}


def test_openjiuwen_agent_rail_multiturn_hitl_lifecycle() -> None:
    rail = ProvenanceBoundHitlCardRail(default_thread_id="approval_1")
    try:
        from openjiuwen.core.single_agent.rail.base import AgentRail as RealAgentRail
        assert isinstance(rail, RealAgentRail)
    except ImportError:
        pass

    async def _run() -> None:
        # Turn 1: user states requirement -> after_invoke emits confirmation card
        extra1: dict = {"thread_id": "approval_1", "message_id": "u1"}
        ctx1 = SimpleNamespace(inputs=SimpleNamespace(query="本次变更预算上限为五万元"), extra=extra1)
        await rail.before_invoke(ctx1)
        ledger = rail.ledger_for("approval_1")
        q = ledger.add_user_quote(field_key="budget", label="预算上限", quote="五万元", source_message_id="u1")
        extra1["hitl_proposal"] = {"kind": "user_quote_card", "record_ids": [q.record_id]}
        await rail.after_invoke(ctx1)
        assert "hitl_pending_card" in extra1

        # Turn 2: user confirms -> before_invoke verifies binding and records confirmed field
        extra2: dict = {"thread_id": "approval_1", "message_id": "u2"}
        ctx2 = SimpleNamespace(inputs=SimpleNamespace(query="对，确认无误"), extra=extra2)
        await rail.before_invoke(ctx2)
        assert extra2["hitl_ack_result"]["status"] == "confirmed"
        assert "budget" in extra2["hitl_confirmed_fields"]

    asyncio.run(_run())
