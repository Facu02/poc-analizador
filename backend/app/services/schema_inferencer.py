from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from typing import Any

import boto3
import pandas as pd

from app.core.config import Settings, get_settings
from app.services.input_parser import ParsedInput

log = logging.getLogger(__name__)

CANONICAL_ROLES = frozenset(
    {
        "timestamp",
        "level",
        "client_ip",
        "message",
        "user",
        "status_code",
        "url",
        "bytes_sent",
        "method",
        "session_id",
        "unknown",
    }
)


class SchemaInferenceService:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    async def infer_and_apply(self, parsed: ParsedInput) -> ParsedInput:
        if parsed.input_type == "log":
            return parsed
        df = parsed.dataframe
        if df is None or df.empty or len(df.columns) == 0:
            return parsed
        if parsed.input_type not in {"csv", "json", "jsonl"}:
            return parsed

        try:
            self._ensure_aws_env()
            sample = self._sample_records(df)
            prompt = self._build_prompt(list(df.columns), sample)
            raw = await asyncio.to_thread(self._invoke_bedrock, prompt)
            mapping = self._parse_mapping(raw)
            if not mapping:
                return parsed

            normalized = self._apply_mapping(df, mapping)
            meta = dict(parsed.parse_metadata)
            meta["schema_mapping"] = mapping
            parsed.dataframe = normalized
            if isinstance(parsed.parsed_payload, list):
                parsed.parsed_payload = normalized.to_dict(orient="records")
            parsed.parse_metadata = meta
        except Exception:
            log.exception("schema_inference_failed input_type=%s", parsed.input_type)
        return parsed

    def _sample_records(self, df: pd.DataFrame, n: int = 5) -> list[dict[str, Any]]:
        return self._sanitize_records(df.head(n).to_dict(orient="records"))

    def _sanitize_records(self, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for row in records:
            safe: dict[str, Any] = {}
            for k, v in row.items():
                if hasattr(v, "isoformat"):
                    safe[str(k)] = v.isoformat()
                else:
                    s = str(v) if v is not None else ""
                    safe[str(k)] = s[:200]
            out.append(safe)
        return out

    def _build_prompt(self, columns: list[str], sample: list[dict[str, Any]]) -> str:
        roles = ", ".join(sorted(CANONICAL_ROLES))
        cols_json = json.dumps(columns, ensure_ascii=False)
        sample_json = json.dumps(sample, ensure_ascii=False, indent=2)
        return (
            "You map tabular column names to security log roles for downstream rules.\n"
            f"Allowed role values (use exactly one per column): {roles}.\n"
            "Return ONLY a JSON object: {\"original_column_name\": \"role\", ...} with no markdown.\n"
            "If unsure, use \"unknown\". Map at most one column per role when possible.\n\n"
            f"Columns: {cols_json}\n\n"
            f"Sample rows (max 5):\n{sample_json}"
        )

    def _invoke_bedrock(self, prompt: str) -> str:
        client = boto3.client(
            "bedrock-runtime",
            region_name=self.settings.aws_region,
        )
        response = client.converse(
            modelId=self.settings.bedrock_model_id,
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": 1024, "temperature": 0.1},
        )
        return _extract_converse_text(response)

    def _parse_mapping(self, raw: str) -> dict[str, str]:
        text = raw.strip()
        if "```" in text:
            block = re.search(r"```(?:json)?\s*([\s\S]*?)```", text, re.IGNORECASE)
            if block:
                text = block.group(1).strip()
        data = json.loads(text)
        if not isinstance(data, dict):
            return {}
        out: dict[str, str] = {}
        for k, v in data.items():
            role = str(v).strip().lower()
            if role not in CANONICAL_ROLES:
                role = "unknown"
            out[str(k)] = role
        return out

    def _apply_mapping(self, df: pd.DataFrame, mapping: dict[str, str]) -> pd.DataFrame:
        cols = [str(c) for c in df.columns]
        used_targets: set[str] = {c for c in cols if c in CANONICAL_ROLES - {"unknown"}}
        rename_map: dict[str, str] = {}
        for col in cols:
            target = mapping.get(col, "unknown")
            if target == "unknown" or target not in CANONICAL_ROLES:
                continue
            if col == target:
                continue
            if target in used_targets:
                continue
            rename_map[col] = target
            used_targets.add(target)
        if not rename_map:
            return df
        return df.rename(columns=rename_map)

    def _ensure_aws_env(self) -> None:
        if self.settings.aws_profile:
            os.environ.setdefault("AWS_PROFILE", self.settings.aws_profile)
        if self.settings.aws_access_key_id:
            os.environ.setdefault("AWS_ACCESS_KEY_ID", self.settings.aws_access_key_id)
        if self.settings.aws_secret_access_key:
            os.environ.setdefault("AWS_SECRET_ACCESS_KEY", self.settings.aws_secret_access_key)
        if self.settings.aws_session_token:
            os.environ.setdefault("AWS_SESSION_TOKEN", self.settings.aws_session_token)
        os.environ.setdefault("AWS_REGION", self.settings.aws_region)


def _extract_converse_text(response: dict[str, Any]) -> str:
    out: list[str] = []
    msg = response.get("output", {}).get("message", {})
    for block in msg.get("content", []) or []:
        if isinstance(block, dict) and "text" in block:
            out.append(str(block["text"]))
    return "\n".join(out).strip()
