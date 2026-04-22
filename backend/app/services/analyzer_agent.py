from __future__ import annotations

import json
import logging
from uuid import uuid4

from fastapi import HTTPException, UploadFile

from app.agents.agent_factory import run_agent_from_config
from app.agents.registry import ToolResolveContext
from app.core.config import get_settings
from app.models.schemas import (
    AnalyzerAgentInput,
    AnalyzerAgentResponse,
    AnalyzerAgentResult,
    AnalyzerOutput,
    DatasetCharacterization,
    DatasetTimeRange,
    DebugTrace,
    InitialAgentState,
    ParseQualitySummary,
    PrioritizedFinding,
    RetrievedContext,
    ToolCallLogEntry,
    UsageCost,
)
from app.observability.session_logger import SessionLogger
from app.observability.usage_snapshot import build_usage_from_strands
from app.services.agent_tools import AgentToolRuntime, build_agent_tools, tool_catalog_entries
from app.services.evidence_selector import EvidenceSelector
from app.services.input_parser import InputParser
from app.services.profiler import DataProfiler
from app.services.schema_inferencer import SchemaInferenceService
from app.services.security_analyzer import SecurityAnalyzer
from app.utils.risk_scoring import compute_risk_assessment, risk_level_from_score

log = logging.getLogger(__name__)

MAX_BASELINE_FINDINGS = 6
TEXT_LEVEL_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
TEXT_ANALYZER_MAX_ATTEMPTS = 2


def _finding_severity_counts(findings: list[PrioritizedFinding]) -> dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def _score_from_prioritized_findings(findings: list[PrioritizedFinding]) -> tuple[float, str] | None:
    if not findings:
        return None
    counts = _finding_severity_counts(findings)
    if counts["high"] >= 4:
        score = 78.0 + (counts["high"] - 4) * 3.0 + counts["medium"] * 2.0 + counts["low"] * 1.0
    elif counts["high"] == 3:
        score = 68.0 + counts["medium"] * 3.0 + counts["low"] * 1.0
    elif counts["high"] == 2:
        score = 56.0 + counts["medium"] * 4.0 + counts["low"] * 2.0
    elif counts["high"] == 1:
        score = 38.0 + counts["medium"] * 3.0 + counts["low"] * 2.0
    elif counts["medium"] > 0:
        score = 28.0 + (counts["medium"] - 1) * 5.0 + counts["low"] * 2.0
    else:
        score = 12.0 + max(0, counts["low"] - 1) * 3.0
    score = min(85.0, score)
    return round(score, 1), risk_level_from_score(score)


def _merge_text_dataset_characterization(
    *,
    template: DatasetCharacterization,
    returned: DatasetCharacterization,
) -> DatasetCharacterization:
    return template.model_copy(
        update={
            "risk_score_base": returned.risk_score_base,
            "risk_level_base": returned.risk_level_base,
            "llm_risk_score_base": returned.llm_risk_score_base,
            "llm_risk_level_base": returned.llm_risk_level_base,
        }
    )


def _text_output_needs_repair(structured: AnalyzerOutput) -> bool:
    ds = structured.dataset_characterization
    if str(ds.input_type) != "text":
        return False

    counts = _finding_severity_counts(structured.prioritized_findings)
    no_content = not (
        structured.prioritized_findings
        or structured.candidate_detectors
        or structured.investigation_next_steps
        or structured.uncertainties
    )
    default_risk = float(ds.risk_score_base or 0.0) <= 0.0 and ds.risk_level_base == "LOW"
    derived = _score_from_prioritized_findings(structured.prioritized_findings)
    score = float(ds.risk_score_base or 0.0)
    risk_below_findings = bool(
        derived and TEXT_LEVEL_RANK.get(ds.risk_level_base, 0) < TEXT_LEVEL_RANK.get(derived[1], 0)
    )
    risk_above_findings = bool(
        derived and TEXT_LEVEL_RANK.get(ds.risk_level_base, 0) > TEXT_LEVEL_RANK.get(derived[1], 0)
    )
    risk_score_mismatch = bool(
        (ds.risk_level_base == "LOW" and score >= 25.0)
        or (ds.risk_level_base == "MEDIUM" and not (25.0 <= score < 50.0))
        or (ds.risk_level_base == "HIGH" and not (50.0 <= score < 75.0))
        or (ds.risk_level_base == "CRITICAL" and score < 75.0)
    )
    unsupported_non_low = TEXT_LEVEL_RANK.get(ds.risk_level_base, 0) > TEXT_LEVEL_RANK["LOW"] and not structured.prioritized_findings
    missing_detectors = bool(structured.prioritized_findings and not structured.candidate_detectors)
    unsupported_high = ds.risk_level_base == "HIGH" and (derived is None or derived[0] < 50.0)
    unsupported_critical = ds.risk_level_base == "CRITICAL" and (derived is None or derived[0] < 75.0)
    return (
        (no_content and default_risk)
        or risk_below_findings
        or risk_above_findings
        or risk_score_mismatch
        or unsupported_non_low
        or missing_detectors
        or unsupported_high
        or unsupported_critical
    )


def _normalize_text_output(
    *,
    structured: AnalyzerOutput,
    template: DatasetCharacterization,
) -> AnalyzerOutput:
    llm_risk_score = structured.dataset_characterization.llm_risk_score_base
    llm_risk_level = structured.dataset_characterization.llm_risk_level_base
    if llm_risk_score is None:
        llm_risk_score = structured.dataset_characterization.risk_score_base
    if llm_risk_level is None:
        llm_risk_level = structured.dataset_characterization.risk_level_base

    structured = structured.model_copy(
        update={
            "dataset_characterization": structured.dataset_characterization.model_copy(
                update={
                    "llm_risk_score_base": llm_risk_score,
                    "llm_risk_level_base": llm_risk_level,
                }
            )
        }
    )
    merged_dataset = _merge_text_dataset_characterization(
        template=template,
        returned=structured.dataset_characterization,
    )
    derived = _score_from_prioritized_findings(structured.prioritized_findings)
    if derived and TEXT_LEVEL_RANK.get(merged_dataset.risk_level_base, 0) < TEXT_LEVEL_RANK.get(derived[1], 0):
        merged_dataset = merged_dataset.model_copy(
            update={
                "risk_score_base": derived[0],
                "risk_level_base": derived[1],
            }
        )
    return structured.model_copy(update={"dataset_characterization": merged_dataset})


def _dedup_retrieved_contexts(items: list[RetrievedContext]) -> list[RetrievedContext]:
    seen: set[tuple[str, str, int | None, int | None]] = set()
    out: list[RetrievedContext] = []
    for item in items:
        key = (item.title, item.excerpt, item.page_start, item.page_end)
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


class StructuredAnalyzerAgentService:
    def __init__(self) -> None:
        self.settings = get_settings()

    def build_agent_input(
        self,
        *,
        session_id: str,
        initial_state: InitialAgentState,
        raw_text: str = "",
    ) -> AnalyzerAgentInput:
        dataset = DatasetCharacterization(
            input_type=initial_state.input_type,
            filename=initial_state.filename,
            row_count=initial_state.row_count,
            column_count=initial_state.column_count,
            columns=initial_state.columns[:12],
            log_format=initial_state.log_format,
            datetime_column_candidate=initial_state.datetime_column_candidate,
            time_range=DatasetTimeRange(
                start=(initial_state.temporal_range_hint or {}).get("min"),
                end=(initial_state.temporal_range_hint or {}).get("max"),
            )
            if initial_state.temporal_range_hint
            else None,
            parse_quality=ParseQualitySummary(
                success_rate=initial_state.parse_success_rate,
                notes=[],
            ),
            risk_score_base=initial_state.risk_score_base,
            risk_level_base=initial_state.risk_level_base,
        )
        ecosystem_description: str | None = None
        if initial_state.input_type == "text" and raw_text.strip():
            ecosystem_description = raw_text.strip()

        tools_for_agent = list(initial_state.available_tools)

        return AnalyzerAgentInput(
            session_id=session_id,
            dataset=dataset,
            ecosystem_description=ecosystem_description,
            baseline_findings=initial_state.baseline_findings[:MAX_BASELINE_FINDINGS],
            available_tools=tools_for_agent,
        )

    def run_analyzer_agent(
        self,
        *,
        session_id: str,
        analyzer_input: AnalyzerAgentInput,
        runtime: AgentToolRuntime,
    ) -> tuple[AnalyzerAgentResult, UsageCost]:
        base_prompt = self._build_user_prompt(analyzer_input)
        attempts = TEXT_ANALYZER_MAX_ATTEMPTS if analyzer_input.dataset.input_type == "text" else 1
        last_result: AnalyzerAgentResult | None = None
        last_usage: UsageCost | None = None
        last_structured: AnalyzerOutput | None = None

        try:
            for attempt in range(1, attempts + 1):
                prompt = (
                    base_prompt
                    if attempt == 1 or last_structured is None
                    else self._build_text_repair_prompt(base_prompt, last_structured)
                )
                raw_text, structured, usage = self._run_once(
                    session_id=session_id,
                    prompt=prompt,
                    analyzer_input=analyzer_input,
                    runtime=runtime,
                )
                structured = self._attach_server_fields(
                    structured=structured,
                    analyzer_input=analyzer_input,
                    runtime=runtime,
                )

                result = AnalyzerAgentResult(
                    raw_text=raw_text,
                    structured_output=structured,
                )
                last_result = result
                last_usage = usage
                last_structured = structured

                if analyzer_input.dataset.input_type != "text" or not _text_output_needs_repair(structured):
                    return result, usage

                log.warning(
                    "analyzer_text_output_repair session=%s attempt=%s risk_level=%s risk_score=%s findings=%s detectors=%s",
                    session_id,
                    attempt,
                    structured.dataset_characterization.risk_level_base,
                    structured.dataset_characterization.risk_score_base,
                    len(structured.prioritized_findings),
                    len(structured.candidate_detectors),
                )

            if last_result is None or last_usage is None:
                raise ValueError("Analyzer did not return any result.")
            if analyzer_input.dataset.input_type == "text" and last_structured is not None and _text_output_needs_repair(last_structured):
                derived = _score_from_prioritized_findings(last_structured.prioritized_findings)
                if derived is None:
                    raise HTTPException(
                        status_code=502,
                        detail="Analyzer text output remained semantically invalid after retry.",
                    )
                repaired_dataset = last_structured.dataset_characterization.model_copy(
                    update={
                        "risk_score_base": derived[0],
                        "risk_level_base": derived[1],
                    }
                )
                repaired_output = last_structured.model_copy(update={"dataset_characterization": repaired_dataset})
                last_result = last_result.model_copy(update={"structured_output": repaired_output})
            return last_result, last_usage
        except HTTPException:
            raise
        except Exception as exc:
            log.exception("structured_analyzer_agent_failed session=%s", session_id)
            raise HTTPException(status_code=502, detail=f"Analyzer agent failed explicitly: {exc}") from exc

    def _run_once(
        self,
        *,
        session_id: str,
        prompt: str,
        analyzer_input: AnalyzerAgentInput,
        runtime: AgentToolRuntime,
    ) -> tuple[str, AnalyzerOutput, UsageCost]:
        raw_text, structured, _agent, strands_usage = run_agent_from_config(
            agent_config_id="analyzer",
            settings=self.settings,
            session_id=session_id,
            log_path=runtime.session_log_path,
            prompt=prompt,
            tool_context=ToolResolveContext(settings=self.settings, runtime=runtime),
            langfuse_span_input={
                "session_id": session_id,
                "input_type": analyzer_input.dataset.input_type,
                "filename": analyzer_input.dataset.filename,
            },
            runtime_for_tool_calls=runtime,
            langfuse_metadata_extra={
                "bedrock_model_id": self.settings.bedrock_model_id[:200],
                "row_count": str(analyzer_input.dataset.row_count),
            },
        )

        usage = build_usage_from_strands(
            model_id=self.settings.bedrock_model_id,
            strands_usage=strands_usage,
            note=self._merge_note(runtime),
            tool_calls_count=len(runtime.tool_calls_log),
            tool_output_chars=runtime.tool_output_chars_used,
        )
        return raw_text, structured, usage

    def _attach_server_fields(
        self,
        *,
        structured: AnalyzerOutput,
        analyzer_input: AnalyzerAgentInput,
        runtime: AgentToolRuntime,
    ) -> AnalyzerOutput:
        tool_calls_log = self._build_tool_calls_log(runtime)
        if analyzer_input.dataset.input_type != "text":
            return structured.model_copy(update={"tool_calls_log": tool_calls_log})

        structured = structured.model_copy(update={"tool_calls_log": tool_calls_log})
        return _normalize_text_output(
            structured=structured,
            template=analyzer_input.dataset,
        )

    def _build_user_prompt(self, analyzer_input: AnalyzerAgentInput) -> str:
        input_type = analyzer_input.dataset.input_type

        if input_type == "text":
            description = analyzer_input.ecosystem_description or ""
            dataset_dict = analyzer_input.dataset.model_dump(mode="json")
            dataset_dict.pop("risk_score_base", None)
            dataset_dict.pop("risk_level_base", None)
            dataset_json = json.dumps(
                dataset_dict,
                ensure_ascii=False,
                indent=2,
            )
            return (
                "OPERATING MODE: Ecosystem Description Analysis\n\n"
                f"=== ECOSYSTEM DESCRIPTION ===\n{description}\n=== END DESCRIPTION ===\n\n"
                "Based on the ecosystem description above, perform the following tasks:\n"
                "1. Identify the top attack vectors this application is exposed to (architecture, users, data sensitivity, integrations, known incidents).\n"
                "2. Identify detection gaps: threats with no current monitoring or control.\n"
                "3. Propose up to 5 candidate detectors (DET-001..DET-005), ordered by risk priority (HIGH first).\n"
                "4. Do NOT fabricate events, metrics, or counts not mentioned in the description.\n"
                "5. If external industry context would help, call search_dbir with a short English query BEFORE producing the output.\n\n"
                "Rules:\n"
                "- prioritized_findings: stable ids F-001, F-002, etc. Each finding MUST have a non-empty summary and severity derived from the description.\n"
                "- Each prioritized_finding.candidate_detector_ids MUST be a JSON array of strings (e.g. [\"DET-001\"]); never null.\n"
                "- candidate_detectors: stable ids DET-001, DET-002, etc. Each MUST include: id, name, severity, logic_summary, suggested_threshold, data_requirements.\n"
                "- search_dbir queries must be in English and brief.\n\n"
                "OUTPUT SHAPE (AnalyzerOutput):\n"
                "- dataset_characterization: copy all fields from the template below EXACTLY, then set risk_level_base and risk_score_base based on your analysis.\n"
                "- risk_level_base: one of LOW / MEDIUM / HIGH / CRITICAL, derived from the severity of the vectors and gaps you identified.\n"
                "- risk_score_base: float 0-100 consistent with risk_level_base (LOW<25, MEDIUM 25-49, HIGH 50-74, CRITICAL>=75).\n"
                "- Calibration rubric:\n"
                "  LOW: controls are mostly strong and only minor gaps remain; no meaningful recent incidents.\n"
                "  MEDIUM: there are meaningful gaps or limited recent incidents, but blast radius or compensating controls still constrain impact. Typical examples: MFA only for some roles, manual log review without SIEM, missing periodic access review, sessions too long, mixed secret storage, or one isolated suspicious event without confirmed compromise.\n"
                "  HIGH: there are multiple material gaps affecting sensitive data, privileged access, or monitoring, and the description shows clear evidence of elevated exploitation risk or a serious control failure beyond routine weakness. Typical examples: at least two independently high-severity findings, repeated abuse, plaintext secrets, terminated users retaining access, or major undetected access to highly sensitive data.\n"
                "  CRITICAL: there are several severe gaps around sensitive data or privileged workflows together with repeated serious control failures, confirmed severe abuse, or near-absence of detective/containment controls.\n"
                "- Do not assign HIGH or CRITICAL from a single weak signal or from generic DBIR context alone.\n"
                "- Severity calibration for individual findings: treat governance/monitoring weaknesses such as manual log review, missing automated RBAC review, long session duration, or mixed secret storage as MEDIUM unless the description also gives direct evidence of exploitation, repeated abuse, or severe impact.\n"
                "- If you assign HIGH or CRITICAL, include enough prioritized_findings and candidate_detectors to justify that level. High should normally be supported by at least 2 high-severity findings; Critical should normally be supported by at least 4 high-severity findings or repeated severe failures.\n"
                "- Do not leave risk_level_base/risk_score_base at template defaults when the description clearly contains meaningful exposure or gaps.\n"
                "- All array fields (observed_patterns, prioritized_findings, candidate_detectors, investigation_next_steps, uncertainties, tool_calls_log) MUST be JSON arrays, never null.\n\n"
                f"dataset_characterization template:\n{dataset_json}\n"
            )

        payload = json.dumps(
            analyzer_input.model_dump(mode="json"),
            ensure_ascii=False,
            indent=2,
        )
        return (
            "OPERATING MODE: Security Event Data Analysis\n"
            "Analyze the structured security data for anomalies, behavioral patterns, and indicators of compromise.\n\n"
            "Rules:\n"
            "- Use tools only when they materially improve prioritization or detector proposals.\n"
            "- If you use search_dbir, the query MUST be written in English and should be short and specific.\n"
            "- Treat DBIR results as external support context, not as direct evidence from the uploaded dataset.\n"
            "- Keep observed_patterns, prioritized_findings, candidate_detectors and next steps concise.\n"
            "- Summarize tool evidence briefly in structured fields; avoid pasting large raw dumps.\n"
            "- tool_calls_log must mention only tools you actually used.\n"
            "- prioritized_findings should use stable ids like F-001, F-002.\n"
            "- candidate_detectors should use stable ids like DET-001, DET-002.\n"
            "- Do not invent columns or facts outside the provided context and tool outputs.\n\n"
            f"Prepared context:\n{payload}"
        )

    def _build_text_repair_prompt(self, base_prompt: str, previous_output: AnalyzerOutput) -> str:
        previous_json = json.dumps(previous_output.model_dump(mode="json"), ensure_ascii=False, indent=2)
        return (
            f"{base_prompt}\n\n"
            "REPAIR INSTRUCTIONS:\n"
            "- The previous output was accepted by schema validation but is semantically incomplete.\n"
            "- Do not leave dataset_characterization.risk_level_base/risk_score_base at LOW/0.0 by default.\n"
            "- If the ecosystem description includes attack vectors, missing controls, recent incidents, sensitive data, or monitoring gaps, you MUST reflect that in prioritized_findings and in the risk fields.\n"
            "- Do not assign HIGH or CRITICAL unless the output itself contains enough high-severity prioritized_findings and matching candidate_detectors to support that level.\n"
            "- If the case is meaningfully exposed but still has partial controls and only limited incidents, prefer MEDIUM over HIGH.\n"
            "- Manual log review without SIEM, missing automated RBAC review, long sessions, or mixed secret storage should usually be MEDIUM findings unless the description provides direct evidence of severe exploitation.\n"
            "- If you assign CRITICAL, it must reflect repeated severe failures or near-total absence of meaningful controls; do not use CRITICAL casually.\n"
            "- Re-evaluate the description and return a corrected AnalyzerOutput.\n\n"
            f"Previous invalid output:\n{previous_json}"
        )

    def _merge_note(self, runtime: AgentToolRuntime) -> str:
        lim = "sin límite" if runtime.tool_call_limit <= 0 else str(runtime.tool_call_limit)
        chars = (
            f"{runtime.tool_output_chars_used}/sin límite"
            if runtime.tool_output_char_budget <= 0
            else f"{runtime.tool_output_chars_used}/{runtime.tool_output_char_budget}"
        )
        return f"tool_calls={len(runtime.tool_calls_log)}, tool_limit={lim}, tool_output_chars={chars}"

    def _build_tool_calls_log(self, runtime: AgentToolRuntime) -> list[ToolCallLogEntry]:
        entries: list[ToolCallLogEntry] = []
        for item in runtime.tool_calls_log:
            entries.append(
                ToolCallLogEntry(
                    tool_name=item.tool,
                    used=True,
                    purpose=item.purpose,
                    status="blocked" if item.blocked else "cached" if item.cached else "success",
                )
            )
        return entries


class AnalyzerAgentPipeline:
    def __init__(self) -> None:
        self.settings = get_settings()
        self.parser = InputParser()
        self.schema_inferencer = SchemaInferenceService(self.settings)
        self.profiler = DataProfiler()
        self.security = SecurityAnalyzer()
        self.evidence = EvidenceSelector()
        self.logger = SessionLogger()
        self.agent = StructuredAnalyzerAgentService()

    async def run(self, text: str | None, upload: UploadFile | None) -> AnalyzerAgentResponse:
        return await self._run_impl(text=text, upload=upload)

    async def _run_impl(self, text: str | None, upload: UploadFile | None) -> AnalyzerAgentResponse:
        session_id = str(uuid4())
        log_path = self.logger.create_session(session_id)
        trace_steps: list[dict[str, object]] = []
        log.info("Analizador · sesión=%s · parseo y perfil previo al agente", session_id)

        parsed = await self.parser.parse(text=text, upload=upload)
        self._trace(log_path, trace_steps, "input_detected", {"input_type": parsed.input_type, "filename": parsed.filename})

        if self.settings.schema_inference_enabled:
            parsed = await self.schema_inferencer.infer_and_apply(parsed)
            if parsed.parse_metadata.get("schema_mapping"):
                self._trace(log_path, trace_steps, "schema_normalized", parsed.parse_metadata["schema_mapping"])

        profile = self.profiler.build_profile(parsed.dataframe, parsed.raw_text, parsed.parse_metadata)
        self._trace(log_path, trace_steps, "profile_built", profile.model_dump())

        security_result = self.security.analyze(parsed, profile)
        risk_assessment, _ = compute_risk_assessment(security_result.findings)
        security_result = security_result.model_copy(update={"risk_score": risk_assessment.risk_score})
        self._trace(log_path, trace_steps, "security_analysis", security_result.model_dump())

        initial_state = self.evidence.build(parsed, profile, security_result)
        initial_state = initial_state.model_copy(
            update={"risk_score_base": risk_assessment.risk_score, "risk_level_base": risk_assessment.risk_level}
        )
        self._trace(log_path, trace_steps, "initial_agent_state_built", initial_state.model_dump())

        analyzer_input = self.agent.build_agent_input(
            session_id=session_id,
            initial_state=initial_state,
            raw_text=parsed.raw_text,
        )
        self._trace(log_path, trace_steps, "analyzer_agent_input_built", analyzer_input.model_dump(mode="json"))

        runtime = AgentToolRuntime(
            session_id=session_id,
            parsed=parsed,
            profile=profile,
            security=security_result,
            risk_assessment=risk_assessment,
            tool_call_limit=self.settings.tool_call_limit,
            tool_output_char_budget=self.settings.tool_result_char_budget,
        )
        runtime.session_log_path = log_path
        use_text_mode = parsed.input_type == "text"
        strands_tools: list[object] = build_agent_tools(runtime, include_dataset_tools=not use_text_mode)
        tools_catalog = tool_catalog_entries(strands_tools) if strands_tools else []
        self._trace(log_path, trace_steps, "agent_tools_registered", {"tools": tools_catalog, "tool_count": len(tools_catalog)})

        log.info(
            "Analizador · sesión=%s · agente LLM (Bedrock/herramientas; puede tardar varios minutos)",
            session_id,
        )
        result, usage = self.agent.run_analyzer_agent(
            session_id=session_id,
            analyzer_input=analyzer_input,
            runtime=runtime,
        )
        log.info("Analizador · sesión=%s · agente LLM terminado", session_id)
        self._trace(log_path, trace_steps, "analyzer_structured_output", result.structured_output.model_dump(mode="json"))
        self._trace(log_path, trace_steps, "usage_cost", usage.model_dump())
        if runtime.rag_quality_reports:
            self._trace(
                log_path,
                trace_steps,
                "rag_quality_reports",
                {"reports": [r.model_dump(mode="json") for r in runtime.rag_quality_reports]},
            )

        response = AnalyzerAgentResponse(
            session_id=session_id,
            input_type=parsed.input_type,
            filename=parsed.filename,
            analyzer_output=result.structured_output,
            answer=result,
            usage=usage,
            tool_calls_log=runtime.tool_calls_log,
            debug=DebugTrace(
                steps=trace_steps,
                session_log_path=str(log_path.resolve()),
                parse_success_rate=profile.parse_success_rate,
                agent_tools_catalog=tools_catalog,
                rag_quality_reports=list(runtime.rag_quality_reports),
            ),
            dbir_results=_dedup_retrieved_contexts(runtime.dbir_results),
        )
        return response

    def _trace(self, log_path, trace_steps: list[dict[str, object]], step: str, payload: dict[str, object]) -> None:
        trace_entry = {"step": step, "payload": payload}
        trace_steps.append(trace_entry)
        self.logger.append_step(log_path, step, payload)
