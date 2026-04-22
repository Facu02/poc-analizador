from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from app.core.config import Settings
from app.models.classifier_schemas import ClassifierOutput
from app.models.reporting_schemas import ReportingOutput
from app.models.schemas import AnalyzerOutput
from app.services.agent_tools import AgentToolRuntime, build_agent_tools
from app.services.classifier_tool_budget_hook import ClassifierToolCallBudgetHook
from app.services.mitre_mcp import resolve_mitre_tools

MITRE_TOOLS_DYNAMIC = "mitre_tools_dynamic"
ANALYZER_TOOLS_AUTO = "analyzer_tools_auto"

OUTPUT_REGISTRY: dict[str, type[BaseModel]] = {
    "AnalyzerOutput": AnalyzerOutput,
    "ClassifierOutput": ClassifierOutput,
    "ReportingOutput": ReportingOutput,
}


def get_structured_output_model(name: str) -> type[BaseModel]:
    model = OUTPUT_REGISTRY.get(name)
    if model is None:
        raise KeyError(f"structured_output not registered: {name}")
    return model


@dataclass(frozen=True)
class ToolResolveContext:
    settings: Settings
    runtime: AgentToolRuntime | None = None


def _tool_name(obj: Any) -> str | None:
    spec = getattr(obj, "tool_spec", None)
    if isinstance(spec, dict):
        n = spec.get("name")
        return str(n) if n else None
    return None


def resolve_tools(tool_ids: list[str], ctx: ToolResolveContext) -> list[Any]:
    if not tool_ids:
        return []

    ids = list(dict.fromkeys(tool_ids))

    if ids == [MITRE_TOOLS_DYNAMIC]:
        tools, _ = resolve_mitre_tools(ctx.settings)
        return list(tools)

    if ids == [ANALYZER_TOOLS_AUTO]:
        if ctx.runtime is None:
            raise ValueError("analyzer_tools_auto requires AgentToolRuntime")
        use_text = ctx.runtime.parsed.input_type == "text"
        return build_agent_tools(ctx.runtime, include_dataset_tools=not use_text)

    if ctx.runtime is None:
        raise ValueError("tool list requires AgentToolRuntime except for mitre_tools_dynamic")

    need_dataset = any(tid != "search_dbir" for tid in ids)
    built = build_agent_tools(ctx.runtime, include_dataset_tools=need_dataset)
    by_name: dict[str, Any] = {}
    for item in built:
        name = _tool_name(item)
        if name:
            by_name[name] = item
    out: list[Any] = []
    for tid in ids:
        if tid not in by_name:
            raise KeyError(f"tool {tid!r} not available for this runtime (need_dataset={need_dataset})")
        out.append(by_name[tid])
    return out


def resolve_hooks(hook_ids: list[str], settings: Settings) -> list[Any]:
    hooks: list[Any] = []
    for hid in hook_ids:
        if hid == "classifier_tool_budget":
            cap = int(settings.classifier_max_tool_calls)
            if cap > 0:
                hooks.append(ClassifierToolCallBudgetHook(cap))
    return hooks


def resolve_model_id(settings: Settings, profile: str) -> str:
    if profile == "reporting":
        return settings.resolved_reporting_model_id
    return settings.bedrock_model_id
