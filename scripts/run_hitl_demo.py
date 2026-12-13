"""Multi-domain HITL confirmation card demo (medical summary + contract inference)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hitl_cards import HitlCardLedger


def main() -> int:
    ledger = HitlCardLedger("clinic_thread_1")
    ledger.record_user_turn("u1", "我连续三天晚上咳嗽，而且对青霉素过敏。")
    q1 = ledger.add_user_quote(field_key="symptom", label="主诉症状", quote="连续三天晚上咳嗽", source_message_id="u1")
    q2 = ledger.add_user_quote(field_key="allergy", label="过敏史", quote="对青霉素过敏", source_message_id="u1")

    card = ledger.build_user_quote_card([q1.record_id, q2.record_id])
    # Pause does NOT consume pending card
    ledger.record_user_turn("u2", "先停一下，我接个电话")
    held = ledger.acknowledge_card(
        response_message_id="u2",
        response_text="先停一下，我接个电话",
        displayed_message_id=card.display_message_id,
        displayed_text=card.display_text,
    )
    # Explicit affirmation issues receipts
    ledger.record_user_turn("u3", "对，核对无误，继续吧")
    confirmed = ledger.acknowledge_card(
        response_message_id="u3",
        response_text="对，核对无误，继续吧",
        displayed_message_id=card.display_message_id,
        displayed_text=card.display_text,
    )

    # AI inference card -> disputed -> automatically revoked
    inf = ledger.propose_assistant_inference(
        field_key="trigger_hypothesis",
        label="可能诱因推断",
        claim="夜间咳嗽加重可能与卧室过敏原暴露有关",
        source_message_ids=["u1"],
    )
    inf_card = ledger.build_inference_card(inf.inference_id)
    ledger.record_user_turn("u4", "不对，我白天在公司也会咳，不是卧室问题")
    disputed = ledger.acknowledge_card(
        response_message_id="u4",
        response_text="不对，我白天在公司也会咳，不是卧室问题",
        displayed_message_id=inf_card.display_message_id,
        displayed_text=inf_card.display_text,
    )

    print(json.dumps({
        "held_status": held.status,
        "confirmed_status": confirmed.status,
        "confirmed_fields": sorted(ledger.confirmed_fields()),
        "disputed_status": disputed.status,
        "inference_revoked": ledger.assistant_inferences[inf.inference_id].revoked,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
