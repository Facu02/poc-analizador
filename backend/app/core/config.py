from functools import lru_cache

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    aws_region: str = "us-west-2"
    aws_profile: str = ""
    aws_access_key_id: str = ""
    aws_secret_access_key: str = ""
    aws_session_token: str = ""
    bedrock_model_id: str = "anthropic.claude-3-5-haiku-20241022-v1:0"
    reporting_model_id: str = ""
    backend_host: str = "127.0.0.1"
    backend_port: int = 8000
    public_api_base: str = Field(
        default="",
        validation_alias=AliasChoices("PUBLIC_API_BASE", "public_api_base"),
    )
    frontend_origin: str = "http://localhost:5173"
    log_dir: str = "../logs/sessions"
    tool_call_limit: int = Field(
        default=0,
        validation_alias=AliasChoices("TOOL_CALL_LIMIT", "tool_call_limit"),
    )
    tool_result_char_budget: int = Field(
        default=0,
        validation_alias=AliasChoices(
            "TOOL_RESULT_CHAR_BUDGET",
            "tool_result_char_budget",
            "TOOL_RESULT_TOKEN_BUDGET",
            "tool_result_token_budget",
        ),
    )
    classifier_max_tool_calls: int = Field(
        default=45,
        validation_alias=AliasChoices("CLASSIFIER_MAX_TOOL_CALLS", "classifier_max_tool_calls"),
    )
    schema_inference_enabled: bool = True
    langfuse_public_key: str = Field(
        default="",
        validation_alias=AliasChoices("LANGFUSE_PUBLIC_KEY", "langfuse_public_key"),
    )
    langfuse_secret_key: str = Field(
        default="",
        validation_alias=AliasChoices("LANGFUSE_SECRET_KEY", "langfuse_secret_key"),
    )
    langfuse_host: str = Field(
        default="",
        validation_alias=AliasChoices("LANGFUSE_HOST", "langfuse_host"),
    )
    mitre_mcp_command: str = Field(
        default="mitre-attack-mcp",
        validation_alias=AliasChoices("MITRE_MCP_COMMAND", "mitre_mcp_command"),
    )
    mitre_mcp_data_dir: str = Field(
        default="",
        validation_alias=AliasChoices("MITRE_MCP_DATA_DIR", "mitre_mcp_data_dir"),
    )
    mitre_mcp_startup_timeout: int = Field(
        default=90,
        validation_alias=AliasChoices("MITRE_MCP_STARTUP_TIMEOUT", "mitre_mcp_startup_timeout"),
    )
    rag_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices("RAG_ENABLED", "rag_enabled"),
    )
    rag_source_url: str = Field(
        default="https://www.verizon.com/business/resources/T65f/reports/2025-dbir-data-breach-investigations-report.pdf",
        validation_alias=AliasChoices("RAG_SOURCE_URL", "rag_source_url"),
    )
    rag_collection_name: str = Field(
        default="dbir_2025",
        validation_alias=AliasChoices("RAG_COLLECTION_NAME", "rag_collection_name"),
    )
    rag_persist_dir: str = Field(
        default="../logs/rag/chroma",
        validation_alias=AliasChoices("RAG_PERSIST_DIR", "rag_persist_dir"),
    )
    rag_cache_dir: str = Field(
        default="../logs/rag/cache",
        validation_alias=AliasChoices("RAG_CACHE_DIR", "rag_cache_dir"),
    )
    rag_embedding_model_id: str = Field(
        default="amazon.titan-embed-text-v2:0",
        validation_alias=AliasChoices("RAG_EMBEDDING_MODEL_ID", "rag_embedding_model_id"),
    )
    rag_embedding_dimension: int = Field(
        default=256,
        validation_alias=AliasChoices("RAG_EMBEDDING_DIMENSION", "rag_embedding_dimension"),
    )
    rag_embedding_normalize: bool = Field(
        default=True,
        validation_alias=AliasChoices("RAG_EMBEDDING_NORMALIZE", "rag_embedding_normalize"),
    )
    rag_chunk_target_tokens: int = Field(
        default=1800,
        validation_alias=AliasChoices("RAG_CHUNK_TARGET_TOKENS", "rag_chunk_target_tokens"),
    )
    rag_chunk_overlap_tokens: int = Field(
        default=200,
        validation_alias=AliasChoices("RAG_CHUNK_OVERLAP_TOKENS", "rag_chunk_overlap_tokens"),
    )
    rag_top_k: int = Field(
        default=6,
        validation_alias=AliasChoices("RAG_TOP_K", "rag_top_k"),
    )
    rag_estimated_chars_per_token: float = Field(
        default=4.7,
        validation_alias=AliasChoices("RAG_ESTIMATED_CHARS_PER_TOKEN", "rag_estimated_chars_per_token"),
    )
    rag_query_max_chars: int = Field(
        default=2400,
        validation_alias=AliasChoices("RAG_QUERY_MAX_CHARS", "rag_query_max_chars"),
    )
    rag_rerank_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices("RAG_RERANK_ENABLED", "rag_rerank_enabled"),
    )
    rag_rerank_model: str = Field(
        default="BAAI/bge-reranker-base",
        validation_alias=AliasChoices("RAG_RERANK_MODEL", "rag_rerank_model"),
    )
    rag_rerank_min_score: float = Field(
        default=-100.0,
        validation_alias=AliasChoices("RAG_RERANK_MIN_SCORE", "rag_rerank_min_score"),
    )

    @property
    def cors_allowed_origins(self) -> list[str]:
        raw = (self.frontend_origin or "").strip()
        origins = [part.strip() for part in raw.split(",") if part.strip()]
        if not origins:
            return ["http://localhost:5173"]
        return origins

    @property
    def resolved_reporting_model_id(self) -> str:
        return (self.reporting_model_id or "").strip() or self.bedrock_model_id


@lru_cache
def get_settings() -> Settings:
    return Settings()
