from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from botocore.config import Config as BotocoreConfig
from pydantic import BaseModel

from app.core.bedrock_env import ensure_bedrock_env
from app.core.config import Settings
from app.observability import langfuse_tracing
from app.services.agent_tools import AgentToolRuntime
from app.observability.strands_observability import _strands_observability_callback
from app.observability.usage_snapshot import strands_usage_from_agent_result

TModel = TypeVar("TModel", bound=BaseModel)

BEDROCK_READ_TIMEOUT_SEC = 300


@dataclass(frozen=True)
class LangfuseStrandsConfig:
    span_name: str
    trace_name: str
    tags: list[str]
    generation_name: str
    span_input: dict[str, Any]
    metadata: dict[str, Any]
    record_bedrock_tool_results: bool = True


def build_strands_agent(
    *,
    settings: Settings,
    session_id: str,
    log_path: Path | None,
    model_id: str,
    temperature: float,
    top_p: float | None,
    system_prompt: str,
    tools: list[Any],
    structured_output_model: type[TModel],
    hooks: list[Any] | None,
    langfuse_strands_metrics: bool,
):
    from strands import Agent
    from strands.models import BedrockModel

    model = BedrockModel(
        model_id=model_id,
        region_name=settings.aws_region,
        temperature=temperature,
        boto_client_config=BotocoreConfig(read_timeout=BEDROCK_READ_TIMEOUT_SEC),
    )
    return Agent(
        model=model,
        tools=tools,
        system_prompt=system_prompt,
        structured_output_model=structured_output_model,
        callback_handler=_strands_observability_callback(
            session_id,
            log_path,
            langfuse_strands_metrics=langfuse_strands_metrics,
        ),
        hooks=hooks or None,
    )


def run_structured_strands_agent(
    *,
    settings: Settings,
    session_id: str,
    log_path: Path | None,
    prompt: str,
    model_id: str,
    temperature: float,
    top_p: float | None,
    system_prompt: str,
    tools: list[Any],
    structured_output_model: type[TModel],
    hooks: list[Any] | None = None,
    langfuse: LangfuseStrandsConfig | None,
    runtime_for_tool_calls: AgentToolRuntime | None = None,
) -> tuple[str, TModel, Any, dict[str, Any]]:
    ensure_bedrock_env(settings)
    use_langfuse = langfuse is not None and langfuse_tracing.is_configured()

    if use_langfuse:
        langfuse_tracing.sync_env_from_settings()
        from langfuse import get_client, propagate_attributes

        lf = get_client()
        cfg = langfuse
        with lf.start_as_current_observation(as_type="span", name=cfg.span_name, input=cfg.span_input):
            with propagate_attributes(
                session_id=session_id,
                trace_name=cfg.trace_name,
                tags=cfg.tags,
                metadata=cfg.metadata,
            ):
                with lf.start_as_current_observation(
                    as_type="generation",
                    name=cfg.generation_name,
                    model=model_id,
                ) as gen:
                    gen.update(input=langfuse_tracing.truncate_text(prompt))
                    agent = build_strands_agent(
                        settings=settings,
                        session_id=session_id,
                        log_path=log_path,
                        model_id=model_id,
                        temperature=temperature,
                        top_p=top_p,
                        system_prompt=system_prompt,
                        tools=tools,
                        structured_output_model=structured_output_model,
                        hooks=hooks,
                        langfuse_strands_metrics=True,
                    )
                    result = agent(prompt)
                    raw_text = str(result)
                    structured = result.structured_output
                    strands_usage = strands_usage_from_agent_result(result)
                    if not isinstance(structured, structured_output_model):
                        gen.update(
                            level="ERROR",
                            status_message=f"Strands did not return a validated {structured_output_model.__name__}.",
                        )
                        raise ValueError(f"Strands did not return a validated {structured_output_model.__name__}.")
                    if cfg.record_bedrock_tool_results:
                        langfuse_tracing.record_bedrock_tool_results_from_agent_messages(
                            getattr(agent, "messages", None)
                        )
                    gen.update(output=langfuse_tracing.truncate_text(raw_text))
                if runtime_for_tool_calls is not None:
                    langfuse_tracing.record_tool_calls_from_runtime(runtime_for_tool_calls.tool_calls_log)
        return raw_text, structured, agent, strands_usage

    agent = build_strands_agent(
        settings=settings,
        session_id=session_id,
        log_path=log_path,
        model_id=model_id,
        temperature=temperature,
        top_p=top_p,
        system_prompt=system_prompt,
        tools=tools,
        structured_output_model=structured_output_model,
        hooks=hooks,
        langfuse_strands_metrics=False,
    )
    result = agent(prompt)
    raw_text = str(result)
    structured = result.structured_output
    strands_usage = strands_usage_from_agent_result(result)
    if not isinstance(structured, structured_output_model):
        raise ValueError(f"Strands did not return a validated {structured_output_model.__name__}.")
    return raw_text, structured, agent, strands_usage
