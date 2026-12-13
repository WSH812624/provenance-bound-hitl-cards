"""Server-owned conversational event scopes for provenance-bound HITL confirmation cards.

Observed topic breaks open fresh event scopes; ambiguous mixed-event messages fail closed
so extracted quotes from two different incidents are never merged into one confirmation card.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping
import uuid

_BREAK_RE = re.compile(
    r"换(?:个|一个|一下)?(?:话题|例子|事项|合同|方案)|聊点别的|先不说这个|不聊这个|说点别的|聊别的|"
    r"另(?:外)?一(?:次|件事|个例子|个场景|段经历|份合同|个方案)|另(?:一)?个话题|"
    r"(?:下|新|不同)(?:的)?一?(?:件事|个例子|个场景|个事项)|回到(?:上一次|上一件事|另一个话题)|"
    r"重新开始|从头说"
)
_RETURN_RE = re.compile(
    r"(?:我(?:想|要)|咱们|我们|能不能|可以)?(?:先)?(?:回到|接着聊|继续说)"
    r"(?:上一件事|刚才那件事|上个话题|前一件事)(?:[，,]就是[^？！?]+)?[。？！?吧]*"
)
_HOLD_RE = re.compile(
    r"(?:先|暂时)?(?:暂停|停止|中止)(?:分析|溯源|核对|讨论|确认|审批)?|先不聊|先停一下|先别(?:分析|继续|问|确认)|等一下再说"
)
_SPECIAL_START = ("我想", "我想换", "咱们", "我们", "先", "接下来", "现在", "要不", "嗯", "对", "可以", "不过", "但是")


def detect_event_break(text: str) -> bool:
    return bool(_BREAK_RE.search(text or ""))


def is_return_request(text: str) -> bool:
    return bool(_RETURN_RE.fullmatch((text or "").strip()))


def is_review_hold(text: str, *, status: str = "active") -> bool:
    """True when the turn requests a pause/stop and must NOT consume a pending confirmation card."""
    return status in ("paused", "aborted") or bool(_HOLD_RE.search(text or ""))


def is_mixed_event_turn(text: str) -> bool:
    """Detect a single message that talks about two distinct incidents around a topic break."""
    match = _BREAK_RE.search(text or "")
    if not match:
        return False
    before = (text or "")[:match.start()].strip(" ，、。？！；：")
    if len(before) > 10 or (len(before) > 5 and not before.startswith(_SPECIAL_START)):
        return True
    tail = (text or "")[match.end():]
    extra = _BREAK_RE.search(tail)
    return bool(extra and len(tail[:extra.start()].strip(" ，、。？！；：")) > 8)


@dataclass
class EventScope:
    event_id: str
    thread_id: str
    cycle: int

    def to_dict(self) -> dict[str, Any]:
        return {"event_id": self.event_id, "thread_id": self.thread_id, "cycle": self.cycle}


def prepare_turn_scope(
    current_scope: EventScope | None,
    text: str,
    thread_id: str,
    cycle: int,
    *,
    allow_return_continuation: bool = True,
) -> tuple[EventScope, bool]:
    """Advance or preserve server-owned event scope.

    Returns ``(active_scope, is_mixed_event)``. When ``is_mixed_event`` is True, callers
    must NOT attach quotes extracted from this message to ``active_scope``.
    """
    raw = text or ""
    break_hit = detect_event_break(raw) and not (
        allow_return_continuation and current_scope is not None and is_return_request(raw)
    )
    if (
        current_scope is None
        or current_scope.thread_id != thread_id
        or current_scope.cycle != cycle
        or break_hit
    ):
        scope = EventScope(event_id=f"event_{uuid.uuid4().hex}", thread_id=thread_id, cycle=cycle)
    else:
        scope = current_scope
    return scope, is_mixed_event_turn(raw)
