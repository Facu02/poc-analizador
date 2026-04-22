from typing import Optional

from fastapi import APIRouter, File, Form, UploadFile

from app.models.classifier_schemas import ClassifierAgentResponse, ClassifierAnalyzeRequest, PipelineResponse
from app.models.reporting_schemas import ReportingAgentResponse, ReportingAnalyzeRequest, ReportingPipelineResponse
from app.models.schemas import AnalyzerAgentResponse
from app.services.analyzer_agent import AnalyzerAgentPipeline
from app.services.classifier_agent import ClassifierAgentPipeline
from app.services.reporting_agent import ReportingAgentPipeline


router = APIRouter(tags=["analysis"])
analyzer_agent_pipeline = AnalyzerAgentPipeline()
classifier_agent_pipeline = ClassifierAgentPipeline()
reporting_agent_pipeline = ReportingAgentPipeline()


@router.post("/analyze/analyzer", response_model=AnalyzerAgentResponse)
async def analyze_with_structured_agent(
    text: Optional[str] = Form(default=None),
    file: Optional[UploadFile] = File(default=None),
) -> AnalyzerAgentResponse:
    return await analyzer_agent_pipeline.run(text=text, upload=file)


@router.post("/analyze/classifier", response_model=ClassifierAgentResponse)
async def classify_analyzer_output(body: ClassifierAnalyzeRequest) -> ClassifierAgentResponse:
    return await classifier_agent_pipeline.run_standalone(
        analyzer_output=body.analyzer_output,
    )


@router.post("/analyze/pipeline", response_model=PipelineResponse)
async def analyze_full_pipeline(
    text: Optional[str] = Form(default=None),
    file: Optional[UploadFile] = File(default=None),
) -> PipelineResponse:
    return await classifier_agent_pipeline.run_full_pipeline(text=text, upload=file)


@router.post("/analyze/report", response_model=ReportingAgentResponse)
async def generate_report(body: ReportingAnalyzeRequest) -> ReportingAgentResponse:
    return await reporting_agent_pipeline.run_standalone(body)


@router.post("/analyze/pipeline/reporting", response_model=ReportingPipelineResponse)
async def analyze_pipeline_with_reporting(
    text: Optional[str] = Form(default=None),
    file: Optional[UploadFile] = File(default=None),
) -> ReportingPipelineResponse:
    return await reporting_agent_pipeline.run_full_pipeline(text=text, upload=file)
