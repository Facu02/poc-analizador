from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator

from app.models.schemas import (
    AnalyzerOutput,
    CandidateDetector,
    DebugTrace,
    InputType,
    PrioritizedFinding,
    Severity,
    UncertaintyItem,
    UsageCost,
    _coerce_model_list,
    _coerce_str_list,
)

MitreSource = Literal["mcp"]
MappingConfidence = Literal["high", "medium", "low"]
MergeAction = Literal["merged", "dropped"]


class MitreMapping(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    confidence: MappingConfidence
    rationale: str


class ClassifiedFinding(BaseModel):
    finding_id: str
    title: str
    source_finding_ids: list[str] = Field(default_factory=list)
    source_detector_ids: list[str] = Field(default_factory=list)
    mapped_techniques: list[MitreMapping] = Field(default_factory=list)
    impact: Severity
    priority_rank: int = Field(ge=1)
    classification_summary: str

    @field_validator("source_finding_ids", "source_detector_ids", mode="before")
    @classmethod
    def _coerce_id_lists(cls, v: Any) -> list[str]:
        return _coerce_str_list(v)

    @field_validator("mapped_techniques", mode="before")
    @classmethod
    def _mapped_techniques_list(cls, v: Any) -> Any:
        return _coerce_model_list(v)


class MergedOrDroppedFinding(BaseModel):
    source_finding_id: str
    action: MergeAction
    target_finding_id: Optional[str] = None
    reason: str


class ClassificationUncertainty(BaseModel):
    topic: str
    description: str
    impact: Severity
    mitigation: str = ""


class ClassifierOutput(BaseModel):
    classified_findings: list[ClassifiedFinding] = Field(default_factory=list)
    merged_or_dropped_findings: list[MergedOrDroppedFinding] = Field(default_factory=list)
    top_recommended_detector_ids: list[str] = Field(default_factory=list)
    classification_uncertainties: list[ClassificationUncertainty] = Field(default_factory=list)
    mitre_source: MitreSource = "mcp"


class ClassifierAnalyzeRequest(BaseModel):
    analyzer_output: AnalyzerOutput


class ClassifierAgentInput(BaseModel):
    session_id: str
    dataset_summary: dict[str, Any] = Field(default_factory=dict)
    prioritized_findings: list[PrioritizedFinding] = Field(default_factory=list)
    candidate_detectors: list[CandidateDetector] = Field(default_factory=list)
    uncertainties: list[UncertaintyItem] = Field(default_factory=list)


class ClassifierAgentResult(BaseModel):
    provider: str = "strands-bedrock"
    raw_text: str = ""
    structured_output: ClassifierOutput


class ClassifierAgentResponse(BaseModel):
    session_id: str
    classifier_output: ClassifierOutput
    answer: ClassifierAgentResult
    usage: UsageCost
    debug: DebugTrace
    mitre_connection: MitreSource


class PipelineResponse(BaseModel):
    session_id: str
    input_type: InputType | str = "unknown"
    filename: Optional[str] = None
    analyzer_output: AnalyzerOutput
    analyzer_usage: UsageCost
    analyzer_debug: DebugTrace
    classifier_output: ClassifierOutput
    classifier_answer: ClassifierAgentResult
    classifier_usage: UsageCost
    classifier_debug: DebugTrace
    mitre_connection: MitreSource
