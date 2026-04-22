from __future__ import annotations

import json
import logging
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.config import get_settings
from app.models.schemas import ToolCallRecord

log = logging.getLogger(__name__)
_append_lock = threading.Lock()


class SessionLogger:
    def __init__(self) -> None:
        settings = get_settings()
        self.base_dir = Path(settings.log_dir)

    def create_session(self, session_id: str) -> Path:
        self.base_dir.mkdir(parents=True, exist_ok=True)
        target = self.base_dir / f"{session_id}.json"
        if not target.exists():
            target.write_text(json.dumps({"session_id": session_id, "steps": []}, indent=2), encoding="utf-8")
        return target

    def append_step(self, log_path: Path, step: str, payload: Any) -> None:
        with _append_lock:
            raw = log_path.read_text(encoding="utf-8")
            try:
                existing = json.loads(raw)
            except json.JSONDecodeError as exc:
                backup = log_path.with_suffix(".json.corrupt")
                try:
                    backup.write_text(raw, encoding="utf-8")
                except OSError:
                    pass
                log.exception(
                    "session_log_json_corrupt path=%s err=%s; reset to empty steps",
                    log_path,
                    exc,
                )
                existing = {"session_id": log_path.stem, "steps": []}

            if not isinstance(existing, dict) or "steps" not in existing:
                existing = {"session_id": str(existing.get("session_id", log_path.stem)), "steps": []}

            existing["steps"].append(
                {
                    "step": step,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "payload": self._sanitize(payload),
                }
            )
            serialized = json.dumps(existing, indent=2, ensure_ascii=True)
            tmp = log_path.with_suffix(".json.tmp")
            tmp.write_text(serialized, encoding="utf-8")
            os.replace(tmp, log_path)

    def append_tool_call(self, log_path: Path, tool_call: ToolCallRecord) -> None:
        self.append_step(log_path, "tool_call", tool_call.model_dump())

    def _sanitize(self, payload: Any) -> Any:
        if hasattr(payload, "model_dump"):
            return payload.model_dump()
        if isinstance(payload, dict):
            return {str(key): self._sanitize(value) for key, value in payload.items()}
        if isinstance(payload, list):
            return [self._sanitize(item) for item in payload]
        if hasattr(payload, "isoformat"):
            return payload.isoformat()
        return payload
