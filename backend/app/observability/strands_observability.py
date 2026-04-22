from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from app.observability.session_logger import SessionLogger

log = logging.getLogger(__name__)


def _strands_observability_callback(
    _session_id: str,
    log_path: Path | None,
    *,
    langfuse_strands_metrics: bool = False,
) -> Any:
    def callback(**kwargs: Any) -> None:
        result = kwargs.get("result")
        if result is not None and hasattr(result, "metrics") and hasattr(result, "stop_reason"):
            metrics = result.metrics
            usage = metrics.accumulated_usage
            usage_dict = usage if isinstance(usage, dict) else dict(usage)
            tool_rows: list[dict[str, Any]] = []
            for name, tm in (metrics.tool_metrics or {}).items():
                tool_rows.append(
                    {
                        "tool": name,
                        "call_count": tm.call_count,
                        "success_count": tm.success_count,
                        "error_count": tm.error_count,
                        "total_time_s": round(tm.total_time, 4),
                    }
                )
            payload = {
                "stop_reason": str(result.stop_reason),
                "cycle_count": metrics.cycle_count,
                "accumulated_usage": usage_dict,
                "strands_tool_metrics": tool_rows,
            }
            if log_path is not None:
                SessionLogger().append_step(log_path, "strands_invocation_metrics", payload)
            if langfuse_strands_metrics:
                _langfuse_emit_strands_metrics(usage_dict, result, tool_rows, metrics.cycle_count)
            return

        tool_use = kwargs.get("event", {}).get("contentBlockStart", {}).get("start", {}).get("toolUse")
        if tool_use and log_path is not None:
            name = tool_use.get("name", "?")
            SessionLogger().append_step(
                log_path,
                "strands_model_tool_request",
                {"tool": name, "tool_use_id": tool_use.get("toolUseId")},
            )

    return callback


def _langfuse_emit_strands_metrics(
    usage_dict: dict[str, Any],
    result: Any,
    tool_rows: list[dict[str, Any]],
    cycle_count: int,
) -> None:
    try:
        from app.observability.langfuse_tracing import is_configured, sync_env_from_settings

        if not is_configured():
            return
        sync_env_from_settings()
        from langfuse import get_client

        def _i(key_a: str, key_b: str) -> int | None:
            v = usage_dict.get(key_a)
            if v is None:
                v = usage_dict.get(key_b)
            if v is None:
                return None
            try:
                return int(v)
            except (TypeError, ValueError):
                return None

        usage_details: dict[str, int] = {}
        if (x := _i("inputTokens", "input_tokens")) is not None:
            usage_details["input_tokens"] = x
        if (x := _i("outputTokens", "output_tokens")) is not None:
            usage_details["output_tokens"] = x
        if (x := _i("totalTokens", "total_tokens")) is not None:
            usage_details["total_tokens"] = x
        if (x := _i("cacheReadInputTokens", "cache_read_input_tokens")) is not None:
            usage_details["cache_read_input_tokens"] = x
        if (x := _i("cacheWriteInputTokens", "cache_write_input_tokens")) is not None:
            usage_details["cache_write_input_tokens"] = x
        meta = {
            "strands_stop_reason": str(result.stop_reason),
            "strands_cycle_count": cycle_count,
            "strands_tool_metrics": tool_rows,
            "strands_accumulated_usage": dict(usage_dict),
        }
        get_client().update_current_generation(
            usage_details=usage_details or None,
            metadata=meta,
        )
    except Exception:
        log.debug("langfuse strands metrics skipped", exc_info=True)
