from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from app.models.classifier_schemas import ClassifierOutput
from app.models.schemas import (
    CandidateDetector,
    DebugTrace,
    InvestigationNextStep,
    RetrievedContext,
    UncertaintyItem,
    UsageCost,
)

ReportFormat = Literal["html"]


class ReportingDatasetSummary(BaseModel):
    input_type: str = "unknown"
    filename: Optional[str] = None
    row_count: int = 0
    column_count: int = 0
    risk_level_base: str = "LOW"
    risk_score_base: float = 0.0
    llm_risk_level_base: Optional[str] = None
    llm_risk_score_base: Optional[float] = None


class SuggestedOwner(BaseModel):
    team: str
    reason: str = ""


class ReportingContext(BaseModel):
    dataset_summary: ReportingDatasetSummary = Field(default_factory=ReportingDatasetSummary)
    recommended_detectors: list[CandidateDetector] = Field(default_factory=list)
    investigation_next_steps: list[InvestigationNextStep] = Field(default_factory=list)
    analyzer_uncertainties: list[UncertaintyItem] = Field(default_factory=list)
    suggested_owners: list[SuggestedOwner] = Field(default_factory=list)
    reference_contexts: list[RetrievedContext] = Field(default_factory=list)


class ReportingAnalyzeRequest(BaseModel):
    classifier_output: ClassifierOutput
    report_context: Optional[ReportingContext] = None
    session_id: Optional[str] = None


class ReportingOutput(BaseModel):
    report_format: ReportFormat = "html"
    report_title: str
    report_body: str
    report_metadata: dict[str, Any] = Field(default_factory=dict)


class ReportingAgentInput(BaseModel):
    session_id: str
    classifier_output: ClassifierOutput
    report_context: ReportingContext = Field(default_factory=ReportingContext)


class ReportingAgentResult(BaseModel):
    provider: str = "strands-bedrock"
    raw_text: str = ""
    structured_output: ReportingOutput


class ReportingAgentResponse(BaseModel):
    session_id: str
    reporting_output: ReportingOutput
    answer: ReportingAgentResult
    usage: UsageCost
    debug: DebugTrace


class ReportingPipelineResponse(BaseModel):
    session_id: str
    input_type: str = "unknown"
    filename: Optional[str] = None
    analyzer_output: Any
    analyzer_usage: UsageCost
    analyzer_debug: DebugTrace
    classifier_output: ClassifierOutput
    classifier_answer: Any
    classifier_usage: UsageCost
    classifier_debug: DebugTrace
    mitre_connection: str
    reporting_output: ReportingOutput
    reporting_answer: ReportingAgentResult
    reporting_usage: UsageCost
    reporting_debug: DebugTrace
