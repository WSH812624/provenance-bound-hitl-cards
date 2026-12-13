---
name: provenance-bound-hitl-cards
description: Event-scoped, provenance-bound Human-in-the-Loop (HITL) confirmation card and source-isolated inference receipt protocol with native openJiuwen AgentRail. Use when building medical summary confirmation, contract clause verification, approval workflows, or reflective agents that must separate verbatim user quotes from AI interpretations and prevent stale, tampered, or disputed confirmations.
---

# Provenance-Bound HITL Confirmation Cards (`v0.1.0`)

Tamper-evident HITL confirmation protocol + native openJiuwen `AgentRail` (`ProvenanceBoundHitlCardRail`).

## Core Invariants
- **Event Scope Isolation**: `prepare_turn_scope()` rotates event IDs on topic breaks and marks mixed-event messages `is_mixed_event=True` (fail-closed).
- **Origin Isolation**: `user_quote` (verbatim user text) and `assistant_inference` (SHA-256 source-backed AI interpretation, max 1 item per card) never share a ledger.
- **Fail-Closed Acknowledgement**: verifies safety, non-hold, TTL, `display_message_id`, `display_sha256`, `thread_id`, `event_id`, `cycle`, `generation`, active backing records, and review verdict before issuing `ConfirmationReceipt`.
- **Dispute Auto-Revocation & Retroactive Source Blocking**: disputing sets `revoked=True`; blocking a user source message retroactively invalidates dependent receipts via `is_receipt_active()`.

## Quickstart
```bash
python scripts/run_hitl_demo.py
pytest -v
```
