# Provenance-Bound HITL Confirmation Cards

Zero-dependency **event-scoped, cryptographically bound Human-in-the-Loop (HITL) confirmation card & source-isolated inference receipt protocol** with native openJiuwen `AgentRail` (`ProvenanceBoundHitlCardRail`).

## Why This Exists
In high-stakes workflows (clinical triage summaries, legal/contract clause review, change-request approvals, reflective coaching), letting an LLM loosely treat "okay" or silence as confirmation causes severe integrity failures: stale cards get confirmed after a topic switch, AI interpretations get silently promoted as user verbatim facts, or a user saying "wait a second" consumes an approval receipt.

This package enforces five strict protocol guarantees:
1. **Server-Owned Event Scopes (`hitl_cards/events.py`)**: Detects topic breaks and fails closed on mixed-event turns so quotes from two distinct incidents are never merged into one confirmation card.
2. **Strict `user_quote` vs `assistant_inference` Isolation (`hitl_cards/protocol.py`)**: AI interpretations live in a separate ledger backed by SHA-256 hashed live user sources, never enter `user_quotes`, and are capped at **1 inference per confirmation card**.
3. **8-Point Tamper-Evident Card Binding**: Every `ConfirmationCard` binds `(card_id, version, thread_id, event_id, cycle, generation, display_message_id, display_sha256, expires_at)`. Any drift or tampering fails closed.
4. **Pause/Hold Protection & Automatic Dispute Revocation**: Saying `"先停一下"` preserves the pending card without confirming; disputing or contradicting a card automatically marks backing AI inferences `revoked=True`.
5. **Retroactive Receipt Invalidation**: Blocking/withdrawing a source message on a later turn immediately flips `is_receipt_active(receipt) -> False`.

## Quickstart
```bash
python scripts/run_hitl_demo.py
pytest -v
```

## License
Apache-2.0
