from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import HTTPException, UploadFile

from app.agents.agent_factory import run_agent_from_config
from app.agents.registry import ToolResolveContext
from app.core.config import Settings, get_settings
from app.models.classifier_schemas import ClassifiedFinding, ClassifierOutput
from app.models.reporting_schemas import (
    ReportingAgentInput,
    ReportingAgentResponse,
    ReportingAgentResult,
    ReportingAnalyzeRequest,
    ReportingContext,
    ReportingDatasetSummary,
    ReportingOutput,
    ReportingPipelineResponse,
    SuggestedOwner,
)
from app.models.schemas import AnalyzerOutput, CandidateDetector, DebugTrace, RetrievedContext, UsageCost
from app.services.analyzer_agent import AnalyzerAgentPipeline
from app.services.classifier_agent import ClassifierAgentPipeline
from app.observability.usage_snapshot import build_usage_from_strands
from app.services.report_renderer import render_report_document
from app.observability.session_logger import SessionLogger

log = logging.getLogger(__name__)


def _document_api_base(settings: Settings) -> str:
    raw = (settings.public_api_base or "").strip().rstrip("/")
    if raw:
        return raw
    host = (settings.backend_host or "").strip()
    if host in ("", "0.0.0.0"):
        host = "127.0.0.1"
    return f"http://{host}:{int(settings.backend_port)}"


def _infer_team_for_finding(finding: ClassifiedFinding) -> str:
    haystack = " ".join(
        [
            finding.title,
            finding.classification_summary,
            " ".join(mapping.tactic for mapping in finding.mapped_techniques),
            " ".join(mapping.technique_name for mapping in finding.mapped_techniques),
        ]
    ).lower()
    if any(token in haystack for token in ["credential", "account", "identity", "login", "password"]):
        return "Identity / IAM"
    if any(token in haystack for token in ["endpoint", "process", "registry", "powershell", "execution"]):
        return "Endpoint Security"
    if any(token in haystack for token in ["network", "command and control", "lateral", "remote"]):
        return "Network Security"
    return "SOC / Detection Engineering"


def build_reporting_context(
    *,
    classifier_output: ClassifierOutput,
    analyzer_output: AnalyzerOutput | None = None,
    override: ReportingContext | None = None,
    reference_contexts: list[RetrievedContext] | None = None,
) -> ReportingContext:
    if override is not None:
        return override

    dataset_summary = ReportingDatasetSummary()
    selected_detectors: list[CandidateDetector] = []
    investigation_next_steps = []
    analyzer_uncertainties = []

    if analyzer_output is not None:
        ds = analyzer_output.dataset_characterization
        dataset_summary = ReportingDatasetSummary(
            input_type=ds.input_type,
            filename=ds.filename,
            row_count=ds.row_count,
            column_count=ds.column_count,
            risk_level_base=ds.risk_level_base,
            risk_score_base=ds.risk_score_base,
            llm_risk_level_base=ds.llm_risk_level_base,
            llm_risk_score_base=ds.llm_risk_score_base,
        )
        detector_index = {item.id: item for item in analyzer_output.candidate_detectors}
        selected_detectors = [
            detector_index[item_id]
            for item_id in classifier_output.top_recommended_detector_ids
            if item_id in detector_index
        ]
        if not selected_detectors:
            selected_detectors = list(analyzer_output.candidate_detectors[:8])
        investigation_next_steps = list(analyzer_output.investigation_next_steps[:10])
        analyzer_uncertainties = list(analyzer_output.uncertainties[:10])

    suggested_owner_names: list[str] = []
    suggested_owners: list[SuggestedOwner] = []
    for finding in sorted(classifier_output.classified_findings, key=lambda item: item.priority_rank)[:8]:
        team = _infer_team_for_finding(finding)
        if team in suggested_owner_names:
            continue
        suggested_owner_names.append(team)
        suggested_owners.append(
            SuggestedOwner(
                team=team,
                reason=f"Suggested from finding {finding.finding_id} and mapped tactics.",
            )
        )

    return ReportingContext(
        dataset_summary=dataset_summary,
        recommended_detectors=selected_detectors,
        investigation_next_steps=investigation_next_steps,
        analyzer_uncertainties=analyzer_uncertainties,
        suggested_owners=suggested_owners,
        reference_contexts=list(reference_contexts or []),
    )


def build_reporting_agent_input(
    *,
    session_id: str,
    classifier_output: ClassifierOutput,
    report_context: ReportingContext | None = None,
    analyzer_output: AnalyzerOutput | None = None,
    reference_contexts: list[RetrievedContext] | None = None,
) -> ReportingAgentInput:
    return ReportingAgentInput(
        session_id=session_id,
        classifier_output=classifier_output,
        report_context=build_reporting_context(
            classifier_output=classifier_output,
            analyzer_output=analyzer_output,
            override=report_context,
            reference_contexts=reference_contexts,
        ),
    )


class ReportingAgentService:
    def __init__(self) -> None:
        self.settings = get_settings()

    def run_reporting_agent(
        self,
        *,
        session_id: str,
        reporting_input: ReportingAgentInput,
        log_path: Path | None = None,
    ) -> tuple[ReportingAgentResult, UsageCost]:
        prompt = self._build_user_prompt(reporting_input)

        try:
            raw_text, structured, _agent, strands_usage = run_agent_from_config(
                agent_config_id="reporting",
                settings=self.settings,
                session_id=session_id,
                log_path=log_path,
                prompt=prompt,
                tool_context=ToolResolveContext(settings=self.settings, runtime=None),
                langfuse_span_input={"session_id": session_id},
                langfuse_metadata_extra={
                    "bedrock_model_id": self.settings.resolved_reporting_model_id[:200],
                },
            )

            usage = build_usage_from_strands(
                model_id=self.settings.resolved_reporting_model_id,
                strands_usage=strands_usage,
                note="reporting html",
            )

            normalized = self._normalize_output(
                structured=structured,
                classifier_output=reporting_input.classifier_output,
            )
            return (
                ReportingAgentResult(
                    raw_text=raw_text,
                    structured_output=normalized,
                ),
                usage,
            )
        except HTTPException:
            raise
        except Exception as exc:
            log.exception("reporting_agent_failed session=%s", session_id)
            raise HTTPException(status_code=502, detail=f"Reporting agent failed explicitly: {exc}") from exc

    def _build_user_prompt(self, reporting_input: ReportingAgentInput) -> str:
        payload = json.dumps(reporting_input.model_dump(mode="json"), ensure_ascii=False, indent=2)
        input_type = (reporting_input.report_context.dataset_summary.input_type or "").strip()

        if input_type == "text":
            framing_note = (
                "NOTA DE CONTEXTO: Este analisis proviene de una descripcion de ecosistema de aplicacion. "
                "Los detectores son RECOMENDACIONES PROSPECTIVAS, no incidentes confirmados. "
                "Usa lenguaje como 'se recomienda implementar', 'el perfil de riesgo sugiere', 'la superficie expuesta requiere'. "
                "La seccion de hallazgos debe titularse 'Vectores de Riesgo Identificados' y los detectores 'Plan de Deteccion Recomendado'.\n"
            )
        else:
            framing_note = (
                "NOTA DE CONTEXTO: Este analisis proviene de datos de eventos de seguridad. "
                "Los hallazgos representan anomalias observadas. Usa lenguaje de respuesta a incidentes cuando corresponda.\n"
            )

        return (
            f"{framing_note}\n"
            "Produce un informe HTML de seguridad detallado en espanol.\n"
            "Reglas:\n"
            "- report_format must be html.\n"
            "- report_body debe ser HTML semantico prolijo, apto para renderizado directo en navegador.\n"
            "- En el resumen ejecutivo incluye una grilla de metricas clave (puedes usar .meta-grid y .meta-card del CSS) con al menos: "
            "Nivel de Riesgo Validado (report_context.dataset_summary.risk_level_base), "
            "Puntuacion Validada (report_context.dataset_summary.risk_score_base como numero sobre 100), "
            "Tipo de Input y Referencia DBIR. "
            "Si report_context.dataset_summary.llm_risk_level_base existe, agrega tambien la Opinion Inicial del LLM "
            "(nivel y score) y explicita si coincide o discrepa con la evaluacion validada. "
            "Explica en una o dos oraciones que la puntuacion validada fue asignada por el analizador en base a la severidad de los vectores y gaps identificados en el ecosistema.\n"
            "- Incluye estas secciones: resumen ejecutivo, alcance/contexto, hallazgos priorizados (o vectores de riesgo), "
            "mapping MITRE ATT&CK, detectores recomendados (o plan de deteccion), "
            "contraste de evaluacion de riesgo, "
            "Comparativa DBIR vs ecosistema (ver reglas DBIR abajo), acciones concretas, "
            "owners/equipos sugeridos, plan de remediacion, limitaciones/incertidumbres y referencias de evidencia.\n"
            "- En la seccion 'Contraste de evaluacion de riesgo' compara explicitamente: "
            "1) la opinion inicial del LLM analizador (si existe), "
            "2) la evaluacion validada del analyzer/pipeline, "
            "3) la calificacion final adoptada por el informe. "
            "Justifica la decision final con los hallazgos priorizados, los detectores recomendados y las limitaciones del caso; "
            "no digas solo que 'el sistema ajusto el score', explica por que.\n"
            "- No afirmes evidencia que no este respaldada por classifier_output o report_context.\n"
            "- DBIR (report_context.reference_contexts): tratado como informacion complementaria al analisis, no como sustituto del input. "
            "Vincula explicitamente patrones o temas que aparezcan en esos fragmentos con lo descrito en el ecosistema o en los hallazgos "
            "(ej.: 'esto coincide con el patron X que refleja el DBIR en pag. Y–Z'). "
            "Si un patron del DBIR no tiene contraparte en el ecosistema o en los datos analizados, indicalo como gap: 'no observado', "
            "'no cubierto en la descripcion' o match bajo, sin inventar hechos.\n"
            "- Si hay al menos un elemento en reference_contexts: incluye una subseccion clara titulada "
            "'Comparativa DBIR vs ecosistema' (input_type text) o 'Comparativa DBIR vs perfil de deteccion' (eventos), "
            "con tabla o lista: tema o patron (del DBIR o cruzado con el analisis) | grado de alineacion "
            "(match alto | match medio | match bajo | no observado) | una linea de justificacion; cita paginas "
            "(page_start/page_end) cuando consten en el fragmento.\n"
            "- Si reference_contexts esta vacio: no inventes filas de comparativa; una frase breve en limitaciones "
            "indicando que no hubo fragmentos DBIR en esta sesion para contrastar.\n"
            "- Manten el informe detallado, accionable y completamente en espanol; no produzcas markdown.\n\n"
            f"Payload de reporting:\n{payload}"
        )

    def _normalize_output(
        self,
        *,
        structured: ReportingOutput,
        classifier_output: ClassifierOutput,
    ) -> ReportingOutput:
        title = (structured.report_title or "").strip() or "Informe de Priorizacion de Detecciones de Seguridad"
        raw_body = structured.report_body or ""
        rendered_html = render_report_document(
            title=title, body_html=raw_body, document_api_base=_document_api_base(self.settings)
        )
        metadata = dict(structured.report_metadata or {})
        metadata.setdefault("priority_findings_count", len(classifier_output.classified_findings))
        metadata.setdefault("recommended_actions_count", len(classifier_output.top_recommended_detector_ids))
        metadata.setdefault("mitre_source", classifier_output.mitre_source)

        return structured.model_copy(
            update={
                "report_title": title,
                "report_body": rendered_html,
                "report_metadata": metadata,
            }
        )


class ReportingAgentPipeline:
    def __init__(self) -> None:
        self.logger = SessionLogger()
        self.service = ReportingAgentService()
        self.analyzer = AnalyzerAgentPipeline()
        self.classifier = ClassifierAgentPipeline()

    def _trace(self, log_path: Path, trace_steps: list[dict[str, object]], step: str, payload: dict[str, object]) -> None:
        trace_steps.append({"step": step, "payload": payload})
        self.logger.append_step(log_path, step, payload)

    async def run_from_classifier_output(
        self,
        *,
        session_id: str,
        classifier_output: ClassifierOutput,
        report_context: ReportingContext | None = None,
        analyzer_output: AnalyzerOutput | None = None,
        reference_contexts: list[RetrievedContext] | None = None,
        session_log_path: Path | str | None = None,
    ) -> ReportingAgentResponse:
        log_path = Path(session_log_path) if session_log_path else self.logger.create_session(session_id)
        trace_steps: list[dict[str, object]] = []

        reporting_input = build_reporting_agent_input(
            session_id=session_id,
            classifier_output=classifier_output,
            report_context=report_context,
            analyzer_output=analyzer_output,
            reference_contexts=reference_contexts,
        )
        self._trace(log_path, trace_steps, "reporting_input_built", reporting_input.model_dump(mode="json"))

        result, usage = self.service.run_reporting_agent(
            session_id=session_id,
            reporting_input=reporting_input,
            log_path=log_path,
        )
        self._trace(log_path, trace_steps, "reporting_structured_output", result.structured_output.model_dump(mode="json"))
        self._trace(log_path, trace_steps, "reporting_usage_cost", usage.model_dump())

        return ReportingAgentResponse(
            session_id=session_id,
            reporting_output=result.structured_output,
            answer=result,
            usage=usage,
            debug=DebugTrace(
                steps=trace_steps,
                session_log_path=str(log_path.resolve()),
                parse_success_rate=None,
                agent_tools_catalog=[],
            ),
        )

    async def run_standalone(self, body: ReportingAnalyzeRequest) -> ReportingAgentResponse:
        session_id = body.session_id or str(uuid4())
        return await self.run_from_classifier_output(
            session_id=session_id,
            classifier_output=body.classifier_output,
            report_context=body.report_context,
            analyzer_output=None,
            session_log_path=None,
        )

    async def run_full_pipeline(self, text: str | None, upload: UploadFile | None) -> ReportingPipelineResponse:
        log.info("Pipeline con informe · fase analizador")
        analyzer_response = await self.analyzer.run(text=text, upload=upload)
        log_path = analyzer_response.debug.session_log_path
        classifier_response = await self.classifier.run_from_analyzer_output(
            session_id=analyzer_response.session_id,
            analyzer_output=analyzer_response.analyzer_output,
            session_log_path=log_path,
        )
        reporting_response = await self.run_from_classifier_output(
            session_id=analyzer_response.session_id,
            classifier_output=classifier_response.classifier_output,
            report_context=None,
            analyzer_output=analyzer_response.analyzer_output,
            reference_contexts=analyzer_response.dbir_results,
            session_log_path=log_path,
        )
        return ReportingPipelineResponse(
            session_id=analyzer_response.session_id,
            input_type=str(analyzer_response.input_type),
            filename=analyzer_response.filename,
            analyzer_output=analyzer_response.analyzer_output,
            analyzer_usage=analyzer_response.usage,
            analyzer_debug=analyzer_response.debug,
            classifier_output=classifier_response.classifier_output,
            classifier_answer=classifier_response.answer,
            classifier_usage=classifier_response.usage,
            classifier_debug=classifier_response.debug,
            mitre_connection=classifier_response.mitre_connection,
            reporting_output=reporting_response.reporting_output,
            reporting_answer=reporting_response.answer,
            reporting_usage=reporting_response.usage,
            reporting_debug=reporting_response.debug,
        )
