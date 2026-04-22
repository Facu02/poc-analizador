from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel

from app.agents.config_loader import load_agent_config, resolve_system_prompt
from app.agents.registry import (
    ToolResolveContext,
    get_structured_output_model,
    resolve_hooks,
    resolve_model_id,
    resolve_tools,
)
from app.agents.strands_runner import LangfuseStrandsConfig, run_structured_strands_agent
from app.core.config import Settings
from app.services.agent_tools import AgentToolRuntime


def run_agent_from_config(
    *,
    agent_config_id: str,
    settings: Settings,
    session_id: str,
    log_path: Path | None,
    prompt: str,
    tool_context: ToolResolveContext,
    langfuse_span_input: dict[str, Any],
    mitre_connection: str | None = None,
    runtime_for_tool_calls: AgentToolRuntime | None = None,
    langfuse_trace_name: str | None = None,
    langfuse_tags_extra: list[str] | None = None,
    langfuse_metadata_extra: dict[str, Any] | None = None,
) -> tuple[str, BaseModel, Any, dict[str, Any]]:
    cfg = load_agent_config(agent_config_id)
    system_prompt = resolve_system_prompt(cfg, mitre_connection=mitre_connection)
    tools = resolve_tools(cfg.tools, tool_context)
    hooks = resolve_hooks(cfg.hooks, settings)
    model_id = resolve_model_id(settings, cfg.model_profile)
    structured_model = get_structured_output_model(cfg.structured_output)
    lf = cfg.langfuse
    tags = list(lf.tags)
    if langfuse_tags_extra:
        tags.extend(langfuse_tags_extra)
    meta = dict(lf.metadata)
    if langfuse_metadata_extra:
        meta.update(langfuse_metadata_extra)
    langfuse = LangfuseStrandsConfig(
        span_name=lf.span_name,
        trace_name=langfuse_trace_name or lf.trace_name,
        tags=tags,
        generation_name=lf.generation_name,
        span_input=langfuse_span_input,
        metadata=meta,
        record_bedrock_tool_results=lf.record_bedrock_tool_results,
    )
    return run_structured_strands_agent(
        settings=settings,
        session_id=session_id,
        log_path=log_path,
        prompt=prompt,
        model_id=model_id,
        temperature=cfg.temperature,
        top_p=cfg.top_p,
        system_prompt=system_prompt,
        tools=tools,
        structured_output_model=structured_model,
        hooks=hooks or None,
        langfuse=langfuse,
        runtime_for_tool_calls=runtime_for_tool_calls,
    )
