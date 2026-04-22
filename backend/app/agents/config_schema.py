from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class LangfuseJsonConfig(BaseModel):
    span_name: str
    trace_name: str
    generation_name: str
    tags: list[str]
    metadata: dict[str, Any] = Field(default_factory=dict)
    record_bedrock_tool_results: bool = True


class AgentJsonConfig(BaseModel):
    id: str
    model_profile: Literal["primary", "reporting"]
    temperature: float
    top_p: float | None = None
    structured_output: str
    tools: list[str]
    hooks: list[str] = Field(default_factory=list)
    langfuse: LangfuseJsonConfig
    system_prompt_path: str | None = None
    system_prompt_paths_by_mitre: dict[str, str] | None = None
