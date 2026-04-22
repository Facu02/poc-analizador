from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import pandas as pd
from strands import tool

from app.models.schemas import (
    ProfileSummary,
    RagQualityReport,
    RetrievedContext,
    RiskAssessment,
    SecurityAnalysisResult,
    ToolCallRecord,
)
from app.services.dbir_rag import DBIRRetriever
from app.services.input_parser import ParsedInput
from app.services.security_analyzer import (
    BURST_RATIO,
    CGI_PROBING_PATTERNS,
    EXPLOIT_PATTERNS,
    MISSING_RESOURCE_PATTERNS,
    PATH_TRAVERSAL_PATTERNS,
    SecurityAnalyzer,
)

MAX_SAMPLE_ROWS = 5
MAX_NUMERIC_COLS = 10
MAX_TOP_IPS = 10
MAX_EXAMPLES = 5
MAX_TEXT_LEN = 200
MAX_PATTERN_GROUPS = 4

logger = logging.getLogger(__name__)


def tool_catalog_entries(tools: list[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in tools:
        spec = getattr(item, "tool_spec", None)
        if isinstance(spec, dict):
            name = spec.get("name") or getattr(item, "tool_name", "") or ""
            desc = spec.get("description") or ""
            schema = spec.get("inputSchema") or spec.get("input_schema")
            out.append({"name": str(name), "description": str(desc)[:800], "input_schema": schema})
    return out


@dataclass
class AgentToolRuntime:
    session_id: str
    parsed: ParsedInput
    profile: ProfileSummary
    security: SecurityAnalysisResult
    risk_assessment: RiskAssessment
    tool_call_limit: int = 0
    tool_output_char_budget: int = 0
    security_analyzer: SecurityAnalyzer = field(default_factory=SecurityAnalyzer)
    dbir_retriever: DBIRRetriever = field(default_factory=DBIRRetriever)
    cache: dict[str, Any] = field(default_factory=dict)
    tool_calls_log: list[ToolCallRecord] = field(default_factory=list)
    rag_quality_reports: list[RagQualityReport] = field(default_factory=list)
    dbir_results: list[RetrievedContext] = field(default_factory=list)
    tool_call_count: int = 0
    tool_output_chars_used: int = 0
    session_log_path: Path | None = None

    def execute_tool(
        self,
        name: str,
        args: dict[str, Any],
        builder: Callable[[], dict[str, Any]],
        *,
        purpose: str = "",
    ) -> dict[str, Any]:
        cache_key = self._cache_key(name, args)
        if cache_key in self.cache:
            cached_payload = self.cache[cache_key]
            self._record_tool_call(name, args, cached_payload, purpose=purpose, cached=True, blocked=False)
            return cached_payload

        if self.tool_call_limit > 0 and self.tool_call_count >= self.tool_call_limit:
            blocked = {"note": f"Tool call limit reached ({self.tool_call_limit})."}
            self._record_tool_call(name, args, blocked, purpose=purpose, cached=False, blocked=True)
            return blocked

        result = builder()
        out_chars = self._result_json_len(result)
        if (
            self.tool_output_char_budget > 0
            and self.tool_output_chars_used + out_chars > self.tool_output_char_budget
        ):
            blocked = {"note": "Tool output size budget reached for this session."}
            self._record_tool_call(name, args, blocked, purpose=purpose, cached=False, blocked=True)
            return blocked

        self.cache[cache_key] = result
        self.tool_call_count += 1
        self.tool_output_chars_used += out_chars
        self._record_tool_call(
            name,
            args,
            result,
            purpose=purpose,
            cached=False,
            blocked=False,
            result_chars=out_chars,
        )
        return result

    def _cache_key(self, name: str, args: dict[str, Any]) -> str:
        return f"{name}:{json.dumps(args, sort_keys=True, default=str)}"

    def _result_json_len(self, payload: Any) -> int:
        return len(json.dumps(payload, default=str, ensure_ascii=False))

    def _record_tool_call(
        self,
        name: str,
        args: dict[str, Any],
        result: Any,
        *,
        purpose: str,
        cached: bool,
        blocked: bool,
        result_chars: int = 0,
    ) -> None:
        summary = self._summarize_result(result, tool_name=name, cached=cached, blocked=blocked)
        record = ToolCallRecord(
            tool=name,
            args=args,
            purpose=purpose,
            result_summary=summary,
            result_chars=result_chars,
            cached=cached,
            blocked=blocked,
        )
        self.tool_calls_log.append(record)
        if self.session_log_path is not None:
            from app.observability.session_logger import SessionLogger

            SessionLogger().append_tool_call(self.session_log_path, record)

    def _summarize_result(
        self, result: Any, tool_name: str = "", cached: bool = False, blocked: bool = False
    ) -> str:
        if blocked and isinstance(result, dict):
            note = result.get("note")
            if isinstance(note, str) and note.strip():
                return note.strip()[:400]
        if tool_name == "search_dbir" and self.rag_quality_reports and not cached:
            last = self.rag_quality_reports[-1]
            qmap = {"high": "alta", "medium": "media", "low": "baja"}
            calidad = qmap.get(str(last.quality_level), last.quality_level)
            if not last.rerank_enabled:
                rr = "desactivado en configuración"
            elif last.avg_rerank_score is not None:
                rr = "activo (cross-encoder)"
            else:
                rr = "activo pero sin scores; orden solo por similitud vectorial"
            top = ""
            if last.chunks:
                passed = [c for c in last.chunks if c.passed]
                pick = passed[0] if passed else last.chunks[0]
                top = (pick.title or pick.section or "")[:80]
            return (
                f"DBIR/RAG: {last.retrieved_raw} fragmentos del índice → "
                f"{last.retrieved_passed} al modelo | calidad {calidad} | re-rank {rr}"
                + (f" | mejor: {top}" if top else "")
            )[:400]
        if isinstance(result, dict):
            note = result.get("note")
            if isinstance(note, str) and note:
                return note[:120]
            keys = ", ".join(list(result.keys())[:5])
            return f"dict[{keys}]"
        return str(result)[:120]


def _ingest_dbir_tool_out(runtime: AgentToolRuntime, out: Any) -> None:
    if not isinstance(out, dict) or out.get("source") != "Verizon DBIR 2025":
        return
    rows = out.get("results")
    if not isinstance(rows, list) or not rows:
        return
    for row in rows:
        if not isinstance(row, dict):
            continue
        runtime.dbir_results.append(
            RetrievedContext(
                source="Verizon DBIR 2025",
                title=str(row.get("title") or ""),
                excerpt=str(row.get("excerpt") or ""),
                page_start=row.get("page_start"),
                page_end=row.get("page_end"),
                section_title=row.get("section_title"),
                relevance_score=float(row.get("relevance_score") or 0.0),
                rerank_score=row.get("rerank_score"),
            )
        )


def build_agent_tools(runtime: AgentToolRuntime, *, include_dataset_tools: bool = True) -> list[Any]:
    def summarize_text(value: Any, max_len: int = MAX_TEXT_LEN) -> str:
        if value is None:
            return ""
        text = value.isoformat() if hasattr(value, "isoformat") else str(value)
        return text if len(text) <= max_len else text[: max_len - 3] + "..."

    def safe_note(note: str) -> dict[str, Any]:
        return {"note": note}

    def searchable_frame() -> pd.DataFrame:
        if runtime.parsed.dataframe is None or runtime.parsed.dataframe.empty:
            return pd.DataFrame()
        return runtime.security_analyzer._searchable_frame(runtime.parsed.dataframe)

    @tool(
        name="search_dbir",
        description=(
            "Search Verizon DBIR 2025 reference material in the local vector index. "
            "The query MUST be written in English. Use it for external threat context, not as direct evidence from the uploaded data."
        ),
    )
    def search_dbir(query: str, top_k: int = 5) -> dict[str, Any]:
        def builder() -> dict[str, Any]:
            clean_query = " ".join((query or "").split()).strip()
            if not clean_query:
                return safe_note("Query is required and must be written in English.")
            if not runtime.dbir_retriever.is_ready():
                return safe_note("DBIR index not available. Run python -m app.rag.index_dbir first.")
            results, quality_report = runtime.dbir_retriever.search(
                clean_query, top_k=max(1, min(int(top_k or 5), 8))
            )
            runtime.rag_quality_reports.append(quality_report)
            from app.observability import langfuse_tracing

            langfuse_tracing.rag_rerank_span_if_configured(clean_query, quality_report)

            if not results:
                return {
                    "query": clean_query,
                    "results": [],
                    "note": "No DBIR matches found for this English query.",
                }
            return {
                "source": "Verizon DBIR 2025",
                "query": clean_query,
                "query_language_requirement": "english",
                "results": [
                    {
                        "title": item.title,
                        "section_title": item.section_title,
                        "excerpt": item.excerpt,
                        "page_start": item.page_start,
                        "page_end": item.page_end,
                        "relevance_score": item.relevance_score,
                        "rerank_score": item.rerank_score,
                    }
                    for item in results
                ],
            }

        out = runtime.execute_tool(
            "search_dbir",
            {"query": query, "top_k": top_k},
            builder,
            purpose="Retrieve supporting industry context from the English Verizon DBIR 2025 report.",
        )
        _ingest_dbir_tool_out(runtime, out)
        return out

    @tool(name="get_parse_quality", description="Resume calidad de parseo y formato detectado del input actual.")
    def get_parse_quality() -> dict[str, Any]:
        return runtime.execute_tool(
            "get_parse_quality",
            {},
            lambda: (
                safe_note("N/A: solo aplica a logs.")
                if runtime.parsed.input_type != "log"
                else {
                    "log_format": runtime.profile.log_format,
                    "parse_success_rate": runtime.profile.parse_success_rate,
                    "parsed_lines": runtime.profile.parsed_lines_count,
                    "partial_lines": runtime.profile.partial_lines_count,
                    "unparsed_lines": runtime.profile.unparsed_lines_count,
                    "parse_notes": runtime.profile.parse_notes[:4],
                }
            ),
            purpose="Assess parse quality and confidence before interpreting suspicious patterns.",
        )

    @tool(name="get_dataset_summary", description="Devuelve resumen acotado del dataset, muestra y estadisticas numericas.")
    def get_dataset_summary(include_sample_rows: bool = True, numeric_cols_limit: int = MAX_NUMERIC_COLS) -> dict[str, Any]:
        def builder() -> dict[str, Any]:
            payload: dict[str, Any] = {
                "row_count": runtime.profile.row_count,
                "column_count": runtime.profile.column_count,
                "high_missing": runtime.profile.columns_high_missing_ratio[:MAX_NUMERIC_COLS],
                "high_cardinality": runtime.profile.high_cardinality_columns[:MAX_NUMERIC_COLS],
                "column_unique_counts": dict(list(runtime.profile.column_unique_counts.items())[:MAX_NUMERIC_COLS]),
            }
            numeric_stats: dict[str, Any] = {}
            for column, stats in list(runtime.profile.numeric_column_stats.items())[: max(1, min(numeric_cols_limit, MAX_NUMERIC_COLS))]:
                numeric_stats[column] = {key: stats[key] for key in ("min", "max", "mean", "p95") if key in stats}
            payload["numeric_stats"] = numeric_stats
            if include_sample_rows:
                payload["sample_rows"] = [
                    {str(key): summarize_text(value) for key, value in row.items()}
                    for row in runtime.profile.sample_rows[:MAX_SAMPLE_ROWS]
                ]
            return payload

        args = {"include_sample_rows": include_sample_rows, "numeric_cols_limit": numeric_cols_limit}
        return runtime.execute_tool(
            "get_dataset_summary",
            args,
            builder,
            purpose="Summarize dataset shape, sample values and numeric ranges.",
        )

    @tool(name="get_risk_breakdown", description="Expone el desglose del score de riesgo ya calculado por Python.")
    def get_risk_breakdown() -> dict[str, Any]:
        return runtime.execute_tool(
            "get_risk_breakdown",
            {},
            lambda: {
                "risk_score": runtime.risk_assessment.risk_score,
                "risk_level": runtime.risk_assessment.risk_level,
                "score_breakdown": [
                    {"component": line.component, "points": line.points, "detail": summarize_text(line.detail, 120)}
                    for line in runtime.risk_assessment.score_breakdown[:8]
                ],
                "top_risk_drivers": [
                    {
                        "code": driver.code,
                        "title": driver.title,
                        "points": driver.points,
                        "severity": driver.severity,
                    }
                    for driver in runtime.risk_assessment.top_risk_drivers[:5]
                ],
            },
            purpose="Explain the Python risk score and its strongest drivers.",
        )

    @tool(name="get_top_client_ips", description="Lista IPs mas frecuentes cuando el input tiene columna client_ip o similar.")
    def get_top_client_ips(top_n: int = MAX_TOP_IPS) -> dict[str, Any]:
        def builder() -> dict[str, Any]:
            if runtime.parsed.dataframe is None or runtime.parsed.dataframe.empty:
                return safe_note("N/A: no hay datos tabulares.")
            findings = runtime.security_analyzer._ip_analysis(runtime.parsed.dataframe, runtime.profile)
            if not findings:
                return safe_note("N/A: no se detectaron columnas de IP.")
            evidence = findings[0].evidence
            top_ips = list((evidence.get("top_ips") or {}).items())[: max(1, min(top_n, MAX_TOP_IPS))]
            return {
                "ips": [{"ip": ip, "count": int(count)} for ip, count in top_ips],
                "unique_ip_count": int(evidence.get("distinct_ips") or 0),
            }

        return runtime.execute_tool(
            "get_top_client_ips",
            {"top_n": top_n},
            builder,
            purpose="Quantify the main client IPs involved in suspicious activity.",
        )

    @tool(name="get_pattern_counts", description="Cuenta patrones de scanning, traversal, exploit y niveles de log.")
    def get_pattern_counts(pattern_groups: list[str] | None = None) -> dict[str, Any]:
        def builder() -> dict[str, Any]:
            frame = searchable_frame()
            if frame.empty:
                return safe_note("N/A: no hay dataframe apto para patrones.")
            selected_groups = (pattern_groups or ["exploit", "path_traversal", "cgi_probing", "missing_resource"])[:MAX_PATTERN_GROUPS]
            mappings = {
                "exploit": EXPLOIT_PATTERNS,
                "path_traversal": PATH_TRAVERSAL_PATTERNS,
                "cgi_probing": CGI_PROBING_PATTERNS,
                "missing_resource": MISSING_RESOURCE_PATTERNS,
            }
            counts: dict[str, Any] = {}
            for group in selected_groups:
                patterns = mappings.get(group)
                if not patterns:
                    continue
                counts[group] = {
                    name: int(frame["search_blob"].str.contains(pattern, na=False, regex=True).sum())
                    for name, pattern in patterns.items()
                }
            levels = frame["level"].replace("", pd.NA).dropna()
            counts["log_level_distribution"] = {
                str(key): int(value) for key, value in levels.value_counts().head(10).to_dict().items()
            }
            return counts

        return runtime.execute_tool(
            "get_pattern_counts",
            {"pattern_groups": pattern_groups},
            builder,
            purpose="Measure exploit, traversal and probing pattern prevalence.",
        )

    @tool(name="get_examples_for_pattern", description="Entrega pocos ejemplos sanitizados para un patron o familia de patrones.")
    def get_examples_for_pattern(pattern_name: str, max_examples: int = MAX_EXAMPLES) -> dict[str, Any]:
        def builder() -> dict[str, Any]:
            frame = searchable_frame()
            if frame.empty:
                return {"pattern_name": pattern_name, "examples": [], "note": "N/A: no hay dataframe apto."}
            normalized = (pattern_name or "").strip().lower()
            groups = {
                **{name: pattern for name, pattern in EXPLOIT_PATTERNS.items()},
                **{name: pattern for name, pattern in PATH_TRAVERSAL_PATTERNS.items()},
                **{name: pattern for name, pattern in CGI_PROBING_PATTERNS.items()},
                **{name: pattern for name, pattern in MISSING_RESOURCE_PATTERNS.items()},
            }
            pattern = groups.get(normalized)
            if pattern is None:
                return {"pattern_name": pattern_name, "examples": [], "note": "pattern not found"}
            subset = frame.loc[frame["search_blob"].str.contains(pattern, na=False, regex=True)].head(
                max(1, min(max_examples, MAX_EXAMPLES))
            )
            examples = []
            for _, row in subset.iterrows():
                examples.append(
                    {
                        "line_number": int(row.get("line_number") or 0),
                        "message": summarize_text(row.get("message")),
                        "level": summarize_text(row.get("level"), 40),
                        "client_ip": summarize_text(row.get("client_ip"), 40),
                        "timestamp": summarize_text(row.get("timestamp"), 60),
                    }
                )
            return {"pattern_name": pattern_name, "examples": examples}

        return runtime.execute_tool(
            "get_examples_for_pattern",
            {"pattern_name": pattern_name, "max_examples": max_examples},
            builder,
            purpose="Collect sanitized examples for a specific suspicious pattern.",
        )

    @tool(name="get_burst_activity", description="Cuantifica posibles rafagas por IP o por tiempo con caps de salida.")
    def get_burst_activity(burst_ratio: float = BURST_RATIO, min_events: int = 5) -> dict[str, Any]:
        def builder() -> dict[str, Any]:
            if runtime.parsed.dataframe is None or runtime.parsed.dataframe.empty:
                return safe_note("N/A: no hay datos tabulares.")
            findings = runtime.security_analyzer._temporal_bursts(runtime.parsed.dataframe, runtime.profile)
            frame = searchable_frame()
            if frame.empty or "client_ip" not in frame.columns:
                payload = {"burst_ratio_used": burst_ratio, "bursting_ips": []}
                if findings:
                    payload["time_burst"] = findings[0].evidence
                else:
                    payload["note"] = "N/A: sin columna client_ip."
                return payload
            valid = frame[frame["client_ip"] != ""].copy()
            if valid.empty:
                return {"burst_ratio_used": burst_ratio, "bursting_ips": [], "note": "N/A: sin IPs parseadas."}
            timestamps = pd.to_datetime(valid.get("timestamp"), errors="coerce")
            valid = valid.assign(parsed_timestamp=timestamps).dropna(subset=["parsed_timestamp"])
            if valid.empty:
                return {"burst_ratio_used": burst_ratio, "bursting_ips": [], "note": "N/A: sin timestamps parseables."}
            valid["minute_bucket"] = valid["parsed_timestamp"].dt.floor("min")
            per_ip_minute = valid.groupby(["client_ip", "minute_bucket"]).size().sort_values(ascending=False)
            median = float(per_ip_minute.median()) if not per_ip_minute.empty else 0.0
            threshold = max(float(min_events), median * float(burst_ratio))
            bursting = per_ip_minute[per_ip_minute >= threshold].head(MAX_TOP_IPS)
            return {
                "burst_ratio_used": float(burst_ratio),
                "min_events": int(min_events),
                "bursting_ips": [
                    {"ip": ip, "bucket": bucket.isoformat(), "count": int(count), "is_burst": True}
                    for (ip, bucket), count in bursting.items()
                ],
                "time_burst": findings[0].evidence if findings else None,
            }

        args = {"burst_ratio": burst_ratio, "min_events": min_events}
        return runtime.execute_tool(
            "get_burst_activity",
            args,
            builder,
            purpose="Check whether suspicious events cluster into bursts over time.",
        )

    tools: list[Any] = [search_dbir]
    if include_dataset_tools:
        tools.extend(
            [
                get_parse_quality,
                get_dataset_summary,
                get_risk_breakdown,
                get_top_client_ips,
                get_pattern_counts,
                get_examples_for_pattern,
                get_burst_activity,
            ]
        )
    return tools
