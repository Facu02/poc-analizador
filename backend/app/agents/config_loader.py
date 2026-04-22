from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from app.agents.config_schema import AgentJsonConfig

_CONFIG_DIR = Path(__file__).resolve().parent / "config"
_PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"


@lru_cache
def load_agent_config(agent_id: str) -> AgentJsonConfig:
    path = _CONFIG_DIR / f"{agent_id}.json"
    if not path.is_file():
        raise FileNotFoundError(f"agent config not found: {path}")
    return AgentJsonConfig.model_validate_json(path.read_text(encoding="utf-8"))


def load_prompt_file(relative_name: str) -> str:
    path = _PROMPTS_DIR / relative_name
    if not path.is_file():
        raise FileNotFoundError(f"prompt file not found: {path}")
    return path.read_text(encoding="utf-8").strip()


def resolve_system_prompt(cfg: AgentJsonConfig, *, mitre_connection: str | None = None) -> str:
    if cfg.system_prompt_paths_by_mitre:
        key = mitre_connection or "mcp"
        rel = cfg.system_prompt_paths_by_mitre.get(key)
        if not rel:
            raise KeyError(f"no system prompt for mitre variant {key!r}")
        return load_prompt_file(rel)
    if cfg.system_prompt_path:
        return load_prompt_file(cfg.system_prompt_path)
    raise ValueError(f"agent {cfg.id!r} has no system_prompt_path configured")
