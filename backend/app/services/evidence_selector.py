from __future__ import annotations

import json

import pandas as pd

from app.models.schemas import (
    AvailableToolDescriptor,
    InitialAgentState,
    ProfileSummary,
    SecurityAnalysisResult,
)
from app.services.input_parser import ParsedInput
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
DEFAULT_MAX_CHARS = 3_000
MAX_FINDINGS = 8
MAX_COLUMNS = 30
MAX_AVAILABLE_TOOLS = 8


class EvidenceSelector:
    def __init__(self, max_serialized_chars: int = DEFAULT_MAX_CHARS) -> None:
        self.max_serialized_chars = max_serialized_chars

    def build(
        self,
        parsed: ParsedInput,
        profile: ProfileSummary,
        security: SecurityAnalysisResult,
    ) -> InitialAgentState:
        findings = sorted(
            security.findings,
            key=lambda finding: (SEVERITY_ORDER.get(finding.severity, 9), finding.code),
        )
        baseline_findings = [finding for finding in findings if finding.severity in {"high", "medium"}][:MAX_FINDINGS]
        state = InitialAgentState(
            input_type=parsed.input_type,
            filename=parsed.filename,
            row_count=profile.row_count,
            column_count=profile.column_count,
            columns=profile.columns[:MAX_COLUMNS],
            dtypes={key: profile.dtypes[key] for key in list(profile.dtypes.keys())[:MAX_COLUMNS]},
            datetime_column_candidate=profile.datetime_column_candidate,
            temporal_range_hint=self._temporal_range_hint(parsed, profile.datetime_column_candidate),
            log_format=profile.log_format,
            parse_success_rate=profile.parse_success_rate,
            baseline_findings=baseline_findings,
            risk_score_base=security.risk_score,
            risk_level_base="LOW",
            available_tools=self._available_tools(parsed.input_type),
        )
        return self._apply_budget(state)

    def _temporal_range_hint(self, parsed: ParsedInput, datetime_column: str | None) -> dict[str, str] | None:
        if parsed.dataframe is None or parsed.dataframe.empty or not datetime_column:
            return None
        if datetime_column not in parsed.dataframe.columns:
            return None
        series = pd.to_datetime(parsed.dataframe[datetime_column], errors="coerce").dropna()
        if series.empty:
            return None
        return {
            "min": series.min().isoformat(),
            "max": series.max().isoformat(),
        }

    def _available_tools(self, input_type: str = "") -> list[AvailableToolDescriptor]:
        if input_type == "text":
            return [AvailableToolDescriptor(name="search_dbir", description="Busca contexto del Verizon DBIR 2025 en el índice local.")]
        tools = [
            AvailableToolDescriptor(name="get_parse_quality", description="Resume calidad de parseo y formato del input."),
            AvailableToolDescriptor(name="get_dataset_summary", description="Devuelve resumen acotado del dataset."),
            AvailableToolDescriptor(name="get_risk_breakdown", description="Expone desglose del score de riesgo."),
            AvailableToolDescriptor(name="get_top_client_ips", description="Lista IPs mas frecuentes cuando existan."),
            AvailableToolDescriptor(name="get_pattern_counts", description="Cuenta patrones de scanning y ataques."),
            AvailableToolDescriptor(name="get_examples_for_pattern", description="Entrega pocos ejemplos sanitizados por patron."),
            AvailableToolDescriptor(name="get_burst_activity", description="Busca rafagas temporales por IP o timestamp."),
        ]
        return tools[:MAX_AVAILABLE_TOOLS]

    def _apply_budget(self, state: InitialAgentState) -> InitialAgentState:
        def blob_len(value: InitialAgentState) -> int:
            return len(json.dumps(value.model_dump(), default=str))

        trimmed = state
        if blob_len(trimmed) <= self.max_serialized_chars:
            return trimmed
        if len(trimmed.baseline_findings) > 4:
            trimmed = trimmed.model_copy(update={"baseline_findings": trimmed.baseline_findings[:4]})
        if blob_len(trimmed) <= self.max_serialized_chars:
            return trimmed
        trimmed = trimmed.model_copy(update={"available_tools": trimmed.available_tools[:4]})
        if blob_len(trimmed) <= self.max_serialized_chars:
            return trimmed
        return trimmed.model_copy(update={"baseline_findings": trimmed.baseline_findings[:2]})
