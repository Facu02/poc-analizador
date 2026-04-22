from __future__ import annotations

import json
import logging
import os
from typing import Any

from app.core.config import get_settings
from app.models.schemas import ToolCallRecord

log = logging.getLogger(__name__)

_MAX_TEXT = 100_000
_MAX_TOOL_JSON = 24_000
_MAX_STRANDS_TOOL_OUT = 48_000


def is_configured() -> bool:
    s = get_settings()
    return bool((s.langfuse_public_key or "").strip() and (s.langfuse_secret_key or "").strip())


def sync_env_from_settings() -> None:
    if not is_configured():
        return
    s = get_settings()
    os.environ["LANGFUSE_PUBLIC_KEY"] = s.langfuse_public_key.strip()
    os.environ["LANGFUSE_SECRET_KEY"] = s.langfuse_secret_key.strip()
    host = (s.langfuse_host or "").strip()
    if host:
        os.environ["LANGFUSE_HOST"] = host


def truncate_text(text: str, max_chars: int = _MAX_TEXT) -> str:
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 24] + "\n...[truncado]..."


def _serialize_for_tool(value: Any, max_len: int) -> Any:
    try:
        raw = json.dumps(value, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        raw = str(value)
    if len(raw) <= max_len:
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return value
    return raw[: max_len - 20] + "…[truncado]"


def _flatten_tool_result_content(tool_result: dict[str, Any]) -> Any:
    chunks: list[Any] = []
    for block in tool_result.get("content") or []:
        if not isinstance(block, dict):
            continue
        if block.get("json") is not None:
            chunks.append(block["json"])
        elif "text" in block:
            chunks.append(block.get("text", ""))
        elif "image" in block or "document" in block:
            chunks.append({"_non_text_block": True, "keys": list(block.keys())[:12]})
    if not chunks:
        return tool_result
    if len(chunks) == 1:
        return chunks[0]
    return chunks


def record_bedrock_tool_results_from_agent_messages(messages: Any) -> None:
    """Emite spans tipo tool en Langfuse a partir del historial Strands/Bedrock (toolUse + toolResult)."""
    if not is_configured() or not messages:
        return
    sync_env_from_settings()
    try:
        from langfuse import get_client

        lf = get_client()
        if not lf._tracing_enabled:
            return
    except Exception:
        return

    pending: dict[str, dict[str, Any]] = {}

    for msg in messages:
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if not isinstance(content, list):
            continue
        for block in content:
            if not isinstance(block, dict):
                continue
            tu = block.get("toolUse")
            if isinstance(tu, dict):
                tid = tu.get("toolUseId")
                if tid:
                    pending[str(tid)] = {"name": tu.get("name") or "?", "input": tu.get("input")}
            tr = block.get("toolResult")
            if not isinstance(tr, dict):
                continue
            tid = tr.get("toolUseId")
            tid_s = str(tid) if tid is not None else ""
            spec = pending.pop(tid_s, {}) if tid_s else {}
            name = spec.get("name") or "bedrock_tool"
            inp = spec.get("input")
            out_payload = _flatten_tool_result_content(tr)
            try:
                if isinstance(out_payload, (dict, list)):
                    out_serialized = json.dumps(out_payload, default=str, ensure_ascii=False)
                else:
                    out_serialized = str(out_payload)
            except (TypeError, ValueError):
                out_serialized = str(out_payload)
            out_truncated = truncate_text(out_serialized, _MAX_STRANDS_TOOL_OUT)
            inp_wrapped = _serialize_for_tool(inp, _MAX_TOOL_JSON)
            status = str(tr.get("status", ""))
            try:
                with lf.start_as_current_observation(
                    as_type="tool",
                    name=str(name),
                    input=inp_wrapped,
                    output={"status": status, "result": out_truncated},
                ):
                    pass
            except Exception:
                log.debug("langfuse bedrock tool span skip name=%s", name, exc_info=True)


def record_tool_calls_from_runtime(tool_calls: list[ToolCallRecord]) -> None:
    from langfuse import get_client

    lf = get_client()
    if not lf._tracing_enabled:
        return
    for rec in tool_calls:
        inp = _serialize_for_tool(rec.args, _MAX_TOOL_JSON)
        out: dict[str, Any] = {
            "result_summary": truncate_text(rec.result_summary or "", 8000),
            "cached": rec.cached,
            "blocked": rec.blocked,
            "result_chars": rec.result_chars,
        }
        if rec.purpose:
            out["purpose"] = rec.purpose
        try:
            with lf.start_as_current_observation(as_type="tool", name=rec.tool, input=inp, output=out):
                pass
        except Exception:
            log.debug("langfuse tool span skip tool=%s", rec.tool, exc_info=True)


def flush_client() -> None:
    if not is_configured():
        return
    try:
        sync_env_from_settings()
        from langfuse import get_client

        get_client().flush()
    except Exception:
        log.debug("langfuse flush failed", exc_info=True)


def rag_rerank_span_if_configured(clean_query: str, quality_report: Any) -> None:
    try:
        if not is_configured():
            return
        sync_env_from_settings()
        from langfuse import get_client

        lf = get_client()
        if not getattr(lf, "_tracing_enabled", True):
            return
        with lf.start_as_current_observation(
            as_type="span",
            name="rag_rerank",
            input={
                "query": clean_query[:2000],
                "raw_count": quality_report.retrieved_raw,
                "rerank_enabled": quality_report.rerank_enabled,
            },
            output={
                "passed": quality_report.retrieved_passed,
                "quality_level": quality_report.quality_level,
                "avg_rerank_score": quality_report.avg_rerank_score,
                "avg_cosine_score": quality_report.avg_cosine_score,
            },
        ):
            pass
    except Exception:
        log.debug("langfuse rag_rerank span skipped", exc_info=True)
