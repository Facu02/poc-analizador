from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator


InputType = Literal["csv", "json", "jsonl", "log", "text", "unknown"]
Severity = Literal["high", "medium", "low"]
RiskLevelLabel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
EvidenceStrength = Literal["high", "medium", "low"]
ToolCallStatus = Literal["success", "cached", "blocked", "error"]


class ProfileSummary(BaseModel):
    row_count: int = 0
    column_count: int = 0
    columns: list[str] = Field(default_factory=list)
    dtypes: dict[str, str] = Field(default_factory=dict)
    missing_values: dict[str, int] = Field(default_factory=dict)
    sample_rows: list[dict[str, Any]] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    numeric_column_stats: dict[str, dict[str, Any]] = Field(default_factory=dict)
    high_cardinality_columns: list[str] = Field(default_factory=list)
    columns_high_missing_ratio: list[str] = Field(default_factory=list)
    column_unique_counts: dict[str, int] = Field(default_factory=dict)
    log_level_distribution: dict[str, int] = Field(default_factory=dict)
    datetime_column_candidate: Optional[str] = None
    log_format: Optional[str] = None
    parse_success_rate: Optional[float] = None
    unparsed_lines_count: int = 0
    parsed_lines_count: int = 0
    partial_lines_count: int = 0
    parse_notes: list[str] = Field(default_factory=list)


class SecurityFinding(BaseModel):
    code: str
    type: str
    severity: Severity
    title: str
    detail: str
    description: str
    field: Optional[str] = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    count: int = 0
    related_ips: list[str] = Field(default_factory=list)
    related_patterns: list[str] = Field(default_factory=list)


class SecurityAnalysisResult(BaseModel):
    findings: list[SecurityFinding] = Field(default_factory=list)
    risk_score: float = 0.0


class ScoreBreakdownLine(BaseModel):
    component: str
    points: float
    detail: str


class RiskDriver(BaseModel):
    code: str
    title: str
    points: float
    severity: str


class RiskAssessment(BaseModel):
    risk_score: float = 0.0
    risk_level: RiskLevelLabel = "LOW"
    scale_max: float = 100.0
    score_breakdown: list[ScoreBreakdownLine] = Field(default_factory=list)
    top_risk_drivers: list[RiskDriver] = Field(default_factory=list)
    normalization_notes: list[str] = Field(default_factory=list)


class AvailableToolDescriptor(BaseModel):
    name: str
    description: str


class InitialAgentState(BaseModel):
    input_type: str
    filename: Optional[str] = None
    row_count: int = 0
    column_count: int = 0
    columns: list[str] = Field(default_factory=list)
    dtypes: dict[str, str] = Field(default_factory=dict)
    datetime_column_candidate: Optional[str] = None
    temporal_range_hint: Optional[dict[str, str]] = None
    log_format: Optional[str] = None
    parse_success_rate: Optional[float] = None
    baseline_findings: list[SecurityFinding] = Field(default_factory=list)
    risk_score_base: float = 0.0
    risk_level_base: RiskLevelLabel = "LOW"
    available_tools: list[AvailableToolDescriptor] = Field(default_factory=list)


class ToolCallRecord(BaseModel):
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    purpose: str = ""
    result_summary: str = ""
    result_chars: int = 0
    cached: bool = False
    blocked: bool = False


RagQualityLevel = Literal["high", "medium", "low"]


class RagChunkScore(BaseModel):
    title: str = ""
    section: str = ""
    page_start: Optional[int] = None
    page_end: Optional[int] = None
    cosine_score: float = 0.0
    rerank_score: Optional[float] = None
    rerank_relative: Optional[float] = None
    final_rank: int = 0
    passed: bool = False


class RagQualityReport(BaseModel):
    query: str
    retrieved_raw: int = 0
    retrieved_passed: int = 0
    avg_cosine_score: float = 0.0
    avg_rerank_score: Optional[float] = None
    rerank_logit_spread: Optional[float] = None
    quality_level: RagQualityLevel = "medium"
    rerank_enabled: bool = False
    rerank_model: Optional[str] = None
    chunks: list[RagChunkScore] = Field(default_factory=list)


class UsageCost(BaseModel):
    model_id: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    cache_read_input_tokens: int = 0
    cache_write_input_tokens: int = 0
    note: Optional[str] = None
    tool_calls_count: int = 0
    tool_output_chars: int = 0


class DebugTrace(BaseModel):
    steps: list[dict[str, Any]] = Field(default_factory=list)
    session_log_path: Optional[str] = None
    parse_success_rate: Optional[float] = None
    agent_tools_catalog: list[dict[str, Any]] = Field(default_factory=list)
    rag_quality_reports: list[RagQualityReport] = Field(default_factory=list)


class RetrievedContext(BaseModel):
    source: str
    title: str = ""
    excerpt: str
    page_start: Optional[int] = None
    page_end: Optional[int] = None
    section_title: Optional[str] = None
    relevance_score: float = 0.0
    rerank_score: Optional[float] = None


class DatasetTimeRange(BaseModel):
    start: Optional[str] = None
    end: Optional[str] = None


class ParseQualitySummary(BaseModel):
    success_rate: Optional[float] = None
    notes: list[str] = Field(default_factory=list)


class DatasetCharacterization(BaseModel):
    input_type: InputType | str = "unknown"
    filename: Optional[str] = None
    row_count: int = 0
    column_count: int = 0
    columns: list[str] = Field(default_factory=list)
    log_format: Optional[str] = None
    datetime_column_candidate: Optional[str] = None
    time_range: Optional[DatasetTimeRange] = None
    parse_quality: ParseQualitySummary = Field(default_factory=ParseQualitySummary)
    risk_score_base: float = 0.0
    risk_level_base: RiskLevelLabel = "LOW"
    llm_risk_score_base: Optional[float] = None
    llm_risk_level_base: Optional[RiskLevelLabel] = None


def _coerce_str_list(v: Any) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        s = v.strip()
        return [s] if s else []
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    return []


def _coerce_model_list(v: Any) -> list:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    return []


class ObservedPattern(BaseModel):
    code: str
    title: str
    severity: Severity
    evidence_strength: EvidenceStrength = "medium"
    rationale: str
    supporting_metrics: dict[str, Any] = Field(default_factory=dict)


class PrioritizedFinding(BaseModel):
    id: str
    title: str
    severity: Severity
    priority_rank: int = Field(ge=1)
    summary: str
    candidate_detector_ids: list[str] = Field(default_factory=list)

    @field_validator("candidate_detector_ids", mode="before")
    @classmethod
    def _candidate_detector_ids_list(cls, v: Any) -> list[str]:
        return _coerce_str_list(v)


class CandidateDetector(BaseModel):
    id: str
    name: str
    severity: Severity
    logic_summary: str
    suggested_threshold: str = ""
    data_requirements: list[str] = Field(default_factory=list)

    @field_validator("data_requirements", mode="before")
    @classmethod
    def _data_requirements_list(cls, v: Any) -> list[str]:
        return _coerce_str_list(v)


class InvestigationNextStep(BaseModel):
    title: str
    reason: str
    priority: Severity


class UncertaintyItem(BaseModel):
    topic: str
    description: str
    impact: Severity
    mitigation: str = ""


class ToolCallLogEntry(BaseModel):
    tool_name: str
    used: bool = True
    purpose: str = ""
    status: ToolCallStatus = "success"


class AnalyzerOutput(BaseModel):
    dataset_characterization: DatasetCharacterization
    observed_patterns: list[ObservedPattern] = Field(default_factory=list)
    prioritized_findings: list[PrioritizedFinding] = Field(default_factory=list)
    candidate_detectors: list[CandidateDetector] = Field(default_factory=list)
    investigation_next_steps: list[InvestigationNextStep] = Field(default_factory=list)
    uncertainties: list[UncertaintyItem] = Field(default_factory=list)
    tool_calls_log: list[ToolCallLogEntry] = Field(default_factory=list)

    @model_validator(mode="after")
    def findings_must_support_risk_level(self) -> "AnalyzerOutput":
        level = self.dataset_characterization.risk_level_base
        min_findings = {"HIGH": 2, "CRITICAL": 3}.get(level, 0)
        if min_findings and len(self.prioritized_findings) < min_findings:
            raise ValueError(
                f"risk_level_base='{level}' requires at least {min_findings} prioritized_findings "
                f"(got {len(self.prioritized_findings)}). Add findings that justify this risk level."
            )
        if self.prioritized_findings and not self.candidate_detectors:
            raise ValueError(
                "candidate_detectors cannot be empty when prioritized_findings is non-empty. "
                "Add at least one detector (DET-001...) for each finding."
            )
        return self


class AnalyzerAgentInput(BaseModel):
    session_id: str
    dataset: DatasetCharacterization
    ecosystem_description: Optional[str] = None
    baseline_findings: list[SecurityFinding] = Field(default_factory=list)
    available_tools: list[AvailableToolDescriptor] = Field(default_factory=list)


class AnalyzerAgentResult(BaseModel):
    provider: str = "strands-bedrock"
    raw_text: str = ""
    structured_output: AnalyzerOutput


class AnalyzerAgentResponse(BaseModel):
    session_id: str
    input_type: InputType | str = "unknown"
    filename: Optional[str] = None
    analyzer_output: AnalyzerOutput
    answer: AnalyzerAgentResult
    usage: UsageCost
    tool_calls_log: list[ToolCallRecord] = Field(default_factory=list)
    debug: DebugTrace
    dbir_results: list[RetrievedContext] = Field(default_factory=list)
