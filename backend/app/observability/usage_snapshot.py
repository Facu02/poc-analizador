from __future__ import annotations

from typing import Any

from app.models.schemas import UsageCost


def strands_usage_from_agent_result(result: Any) -> dict[str, Any]:
    m = getattr(result, "metrics", None)
    if m is None:
        return {}
    return strands_usage_to_dict(getattr(m, "accumulated_usage", None))


def strands_usage_to_dict(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return dict(raw)
    dump = getattr(raw, "model_dump", None)
    if callable(dump):
        try:
            return dict(dump(by_alias=True))
        except TypeError:
            return dict(dump())
    try:
        return dict(raw)
    except (TypeError, ValueError):
        return {}


def _pick_int(d: dict[str, Any], *keys: str) -> int:
    for k in keys:
        v = d.get(k)
        if v is None:
            continue
        try:
            return int(v)
        except (TypeError, ValueError):
            continue
    return 0


def build_usage_from_strands(
    *,
    model_id: str,
    strands_usage: dict[str, Any] | None,
    note: str = "",
    tool_calls_count: int = 0,
    tool_output_chars: int = 0,
) -> UsageCost:
    su = strands_usage or {}
    inp = _pick_int(su, "inputTokens", "input_tokens")
    out = _pick_int(su, "outputTokens", "output_tokens")
    tot = _pick_int(su, "totalTokens", "total_tokens")
    if tot <= 0 and (inp or out):
        tot = inp + out
    return UsageCost(
        model_id=(model_id or "")[:400],
        input_tokens=inp,
        output_tokens=out,
        total_tokens=tot,
        cache_read_input_tokens=_pick_int(su, "cacheReadInputTokens", "cache_read_input_tokens"),
        cache_write_input_tokens=_pick_int(su, "cacheWriteInputTokens", "cache_write_input_tokens"),
        note=note or None,
        tool_calls_count=tool_calls_count,
        tool_output_chars=tool_output_chars,
    )
