from __future__ import annotations

import json
import logging
from pathlib import Path
from uuid import uuid4

from fastapi import HTTPException, UploadFile

from app.agents.agent_factory import run_agent_from_config
from app.agents.registry import ToolResolveContext
from app.core.config import get_settings
from app.models.classifier_schemas import (
    ClassifierAgentInput,
    ClassifierAgentResponse,
    ClassifierAgentResult,
    ClassifierOutput,
    ClassificationUncertainty,
    MitreSource,
    PipelineResponse,
)
from app.models.schemas import AnalyzerOutput, DebugTrace, UncertaintyItem, UsageCost
from app.services.analyzer_agent import AnalyzerAgentPipeline
from app.observability.usage_snapshot import build_usage_from_strands
from app.services.mitre_mcp import resolve_mitre_tools
from app.observability.session_logger import SessionLogger

log = logging.getLogger(__name__)


def build_classifier_agent_input(
    *,
    session_id: str,
    analyzer_output: AnalyzerOutput,
) -> ClassifierAgentInput:
    ds = analyzer_output.dataset_characterization
    dataset_summary = {
        "input_type": ds.input_type,
        "filename": ds.filename,
        "risk_level_base": ds.risk_level_base,
        "risk_score_base": ds.risk_score_base,
        "row_count": ds.row_count,
        "column_count": ds.column_count,
    }
    return ClassifierAgentInput(
        session_id=session_id,
        dataset_summary=dataset_summary,
        prioritized_findings=list(analyzer_output.prioritized_findings),
        candidate_detectors=list(analyzer_output.candidate_detectors),
        uncertainties=list(analyzer_output.uncertainties),
    )


def _merge_step1_uncertainties(
    step1: list[UncertaintyItem],
    existing: list[ClassificationUncertainty],
) -> list[ClassificationUncertainty]:
    seen = {(c.topic.strip().lower(), (c.description or "")[:120]) for c in existing}
    out = list(existing)
    for u in step1:
        key = (u.topic.strip().lower(), (u.description or "")[:120])
        if key in seen:
            continue
        seen.add(key)
        out.append(
            ClassificationUncertainty(
                topic=u.topic,
                description=u.description,
                impact=u.impact,
                mitigation=u.mitigation or "",
            )
        )
    return out


def _sanitize_classifier_output(structured: ClassifierOutput) -> ClassifierOutput:
    merges = [m for m in structured.merged_or_dropped_findings if (m.source_finding_id or "").strip()]
    det_ids = [d.strip() for d in structured.top_recommended_detector_ids if isinstance(d, str) and d.strip()]
    return structured.model_copy(
        update={
            "merged_or_dropped_findings": merges,
            "top_recommended_detector_ids": det_ids,
        }
    )


class ClassifierAgentService:
    def __init__(self) -> None:
        self.settings = get_settings()

    def run_classifier_agent(
        self,
        *,
        session_id: str,
        classifier_input: ClassifierAgentInput,
        mitre_connection: MitreSource,
        log_path: Path | None = None,
    ) -> tuple[ClassifierAgentResult, UsageCost]:
        prompt = self._build_user_prompt(classifier_input, mitre_connection)

        try:
            raw_text, structured, _agent, strands_usage = run_agent_from_config(
                agent_config_id="classifier",
                settings=self.settings,
                session_id=session_id,
                log_path=log_path,
                prompt=prompt,
                tool_context=ToolResolveContext(settings=self.settings, runtime=None),
                langfuse_span_input={
                    "session_id": session_id,
                    "mitre_connection": mitre_connection,
                },
                mitre_connection=mitre_connection,
                langfuse_trace_name=f"datasec_2_classifier_{mitre_connection}",
                langfuse_tags_extra=[f"mitre:{mitre_connection}"],
                langfuse_metadata_extra={
                    "bedrock_model_id": self.settings.bedrock_model_id[:200],
                    "mitre_connection": mitre_connection,
                    "mitre_mcp": "true",
                },
            )

            structured = _sanitize_classifier_output(structured)

            usage = build_usage_from_strands(
                model_id=self.settings.bedrock_model_id,
                strands_usage=strands_usage,
                note=f"classifier mitre_connection={mitre_connection}",
            )

            merged_uncertainties = _merge_step1_uncertainties(
                classifier_input.uncertainties,
                structured.classification_uncertainties,
            )
            structured = structured.model_copy(
                update={
                    "classification_uncertainties": merged_uncertainties,
                    "mitre_source": mitre_connection,
                }
            )

            return (
                ClassifierAgentResult(
                    raw_text=raw_text,
                    structured_output=structured,
                ),
                usage,
            )
        except HTTPException:
            raise
        except Exception as exc:
            log.exception("classifier_agent_failed session=%s", session_id)
            raise HTTPException(status_code=502, detail=f"Classifier agent failed explicitly: {exc}") from exc

    def _build_user_prompt(self, classifier_input: ClassifierAgentInput, mitre_connection: MitreSource) -> str:
        payload = json.dumps(classifier_input.model_dump(mode="json"), ensure_ascii=False, indent=2)
        return (
            f"mitre_connection={mitre_connection}\n"
            "Classify and normalize the following analyzer output.\n"
            "Rules:\n"
            "- Use MCP tools for technique lookup (mitre_connection is always mcp).\n"
            "- classified_findings.finding_id use CF-001, CF-002, ...\n"
            "- source_finding_ids must reference prioritized_findings.id from step 1.\n"
            "- source_detector_ids must reference candidate_detectors.id when applicable.\n"
            "- Keep rationale and classification_summary concise.\n"
            "- mitre_source in JSON will be overwritten server-side; you may set it to the same as mitre_connection.\n"
            "ClassifierOutput shape (strict):\n"
            "- merged_or_dropped_findings MUST be a JSON array. Use [] if nothing was merged or dropped. "
            "Every element MUST include source_finding_id as a non-empty string (e.g. \"F-001\"), action \"merged\" or \"dropped\", and reason as a string. "
            "Never use null for source_finding_id; never omit required keys.\n"
            "- top_recommended_detector_ids MUST be a JSON array of strings (e.g. [\"DET-001\",\"DET-002\"]). Never null. "
            "Prefer ids from candidate_detectors in step 1.\n"
            "- classified_findings, classification_uncertainties MUST be arrays (never null).\n\n"
            f"Analyzer payload:\n{payload}"
        )


class ClassifierAgentPipeline:
    def __init__(self) -> None:
        self.settings = get_settings()
        self.logger = SessionLogger()
        self.service = ClassifierAgentService()
        self.analyzer = AnalyzerAgentPipeline()

    def _trace(self, log_path: Path, trace_steps: list[dict[str, object]], step: str, payload: dict[str, object]) -> None:
        trace_steps.append({"step": step, "payload": payload})
        self.logger.append_step(log_path, step, payload)

    async def run_from_analyzer_output(
        self,
        *,
        session_id: str,
        analyzer_output: AnalyzerOutput,
        session_log_path: Path | str | None = None,
    ) -> ClassifierAgentResponse:
        log_path = Path(session_log_path) if session_log_path else self.logger.create_session(session_id)
        trace_steps: list[dict[str, object]] = []

        classifier_input = build_classifier_agent_input(
            session_id=session_id,
            analyzer_output=analyzer_output,
        )
        self._trace(log_path, trace_steps, "classifier_input_built", classifier_input.model_dump(mode="json"))

        tools, mitre_connection = resolve_mitre_tools(self.settings)
        self._trace(
            log_path,
            trace_steps,
            "mitre_tools_resolved",
            {"mitre_connection": mitre_connection, "tool_count": len(tools)},
        )
        log.info(
            "Clasificador · inicio · sesión=%s · MITRE=%s · herramientas=%s",
            session_id,
            mitre_connection,
            len(tools),
        )

        result, usage = self.service.run_classifier_agent(
            session_id=session_id,
            classifier_input=classifier_input,
            mitre_connection=mitre_connection,
            log_path=log_path,
        )
        self._trace(log_path, trace_steps, "classifier_structured_output", result.structured_output.model_dump(mode="json"))
        self._trace(log_path, trace_steps, "classifier_usage_cost", usage.model_dump())
        log.info(
            "Clasificador · fin · sesión=%s · fuente_MITRE=%s · hallazgos_clasificados=%s",
            session_id,
            result.structured_output.mitre_source,
            len(result.structured_output.classified_findings),
        )

        return ClassifierAgentResponse(
            session_id=session_id,
            classifier_output=result.structured_output,
            answer=result,
            usage=usage,
            debug=DebugTrace(
                steps=trace_steps,
                session_log_path=str(log_path.resolve()),
                parse_success_rate=None,
                agent_tools_catalog=[{"mitre_connection": mitre_connection, "tool_slots": len(tools)}],
            ),
            mitre_connection=mitre_connection,
        )

    async def run_full_pipeline(
        self,
        text: str | None,
        upload: UploadFile | None,
    ) -> PipelineResponse:
        log.info("Pipeline analyze+clasificador · fase analizador")
        analyzer_response = await self.analyzer.run(text=text, upload=upload)
        log_path = analyzer_response.debug.session_log_path
        classifier_response = await self.run_from_analyzer_output(
            session_id=analyzer_response.session_id,
            analyzer_output=analyzer_response.analyzer_output,
            session_log_path=log_path,
        )
        return PipelineResponse(
            session_id=analyzer_response.session_id,
            input_type=analyzer_response.input_type,
            filename=analyzer_response.filename,
            analyzer_output=analyzer_response.analyzer_output,
            analyzer_usage=analyzer_response.usage,
            analyzer_debug=analyzer_response.debug,
            classifier_output=classifier_response.classifier_output,
            classifier_answer=classifier_response.answer,
            classifier_usage=classifier_response.usage,
            classifier_debug=classifier_response.debug,
            mitre_connection=classifier_response.mitre_connection,
        )

    async def run_standalone(
        self,
        *,
        analyzer_output: AnalyzerOutput,
    ) -> ClassifierAgentResponse:
        session_id = str(uuid4())
        return await self.run_from_analyzer_output(
            session_id=session_id,
            analyzer_output=analyzer_output,
            session_log_path=None,
        )
