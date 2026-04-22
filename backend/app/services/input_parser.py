import io
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import pandas as pd
from fastapi import UploadFile

from app.models.schemas import InputType


LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\S+\s+\S+|\S+)?\s*(?P<level>INFO|WARN|WARNING|ERROR|DEBUG|TRACE)?\s*(?P<message>.*)$"
)
APACHE_FULL_PATTERN = re.compile(
    r"^\[(?P<timestamp>[^\]]+)\]\s+\[(?P<level>[^\]]+)\](?:\s+\[client\s+(?P<client_ip>[^\]]+)\])?\s*(?P<message>.*)$",
    re.IGNORECASE,
)
APACHE_BRACKET_PATTERN = re.compile(r"\[(?P<token>[^\]]+)\]")
APACHE_LEVEL_PATTERN = re.compile(r"\b(trace|debug|info|notice|warn|warning|error|crit|critical|alert|emerg)\b", re.IGNORECASE)
CLIENT_TOKEN_PATTERN = re.compile(r"^client\s+(?P<client_ip>.+)$", re.IGNORECASE)
IPV4_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b"
)
APACHE_MIN_DETECTION_RATIO = 0.35


@dataclass
class ParsedInput:
    input_type: InputType
    filename: Optional[str]
    raw_text: str
    dataframe: Optional[pd.DataFrame]
    parsed_payload: Any
    parse_metadata: dict[str, Any] = field(default_factory=dict)


class InputParser:
    async def parse(self, text: Optional[str], upload: Optional[UploadFile]) -> ParsedInput:
        if upload is not None and upload.filename:
            content = await upload.read()
            decoded = content.decode("utf-8", errors="ignore")
            return self._parse_file(upload.filename, decoded)

        cleaned_text = (text or "").strip()
        if not cleaned_text:
            return ParsedInput(
                input_type="unknown",
                filename=None,
                raw_text="",
                dataframe=None,
                parsed_payload="",
            )

        return self._parse_content(filename=None, decoded=cleaned_text)

    def _parse_file(self, filename: str, decoded: str) -> ParsedInput:
        suffix = Path(filename).suffix.lower()
        if suffix == ".csv":
            dataframe = pd.read_csv(io.StringIO(decoded))
            return ParsedInput("csv", filename, decoded, dataframe, dataframe.to_dict(orient="records"))

        if suffix == ".json":
            payload = json.loads(decoded)
            dataframe = self._json_to_dataframe(payload)
            return ParsedInput("json", filename, decoded, dataframe, payload)

        if suffix == ".jsonl":
            rows = [json.loads(line) for line in decoded.splitlines() if line.strip()]
            dataframe = pd.DataFrame(rows)
            return ParsedInput("jsonl", filename, decoded, dataframe, rows)

        if suffix in {".log", ".txt"}:
            log_df, metadata = self._parse_logs(decoded)
            detected_type: InputType = "log" if not log_df.empty else "text"
            return ParsedInput(
                detected_type,
                filename,
                decoded,
                log_df if not log_df.empty else None,
                decoded,
                parse_metadata=metadata,
            )

        return self._parse_content(filename=filename, decoded=decoded)

    def _parse_content(self, filename: Optional[str], decoded: str) -> ParsedInput:
        json_payload = self._try_parse_json(decoded)
        if json_payload is not None:
            dataframe = self._json_to_dataframe(json_payload)
            return ParsedInput("json", filename, decoded, dataframe, json_payload)

        jsonl_payload = self._try_parse_jsonl(decoded)
        if jsonl_payload is not None:
            dataframe = pd.DataFrame(jsonl_payload)
            return ParsedInput("jsonl", filename, decoded, dataframe, jsonl_payload)

        csv_frame = self._try_parse_csv(decoded)
        if csv_frame is not None:
            return ParsedInput("csv", filename, decoded, csv_frame, csv_frame.to_dict(orient="records"))

        log_df, metadata = self._parse_logs(decoded)
        if not log_df.empty:
            has_log_level = (log_df["level"] != "").any()
            has_ip = (log_df["client_ip"] != "").any()
            if has_log_level or has_ip:
                return ParsedInput("log", filename, decoded, log_df, decoded, parse_metadata=metadata)

        return ParsedInput("text", filename, decoded, None, decoded)

    def _json_to_dataframe(self, payload: Any) -> Optional[pd.DataFrame]:
        if isinstance(payload, list):
            return pd.DataFrame(payload)
        if isinstance(payload, dict):
            if all(isinstance(value, list) for value in payload.values()):
                return pd.DataFrame(payload)
            if all(not isinstance(value, (dict, list)) for value in payload.values()):
                return pd.DataFrame([payload])
        return None

    def _parse_logs(self, decoded: str) -> tuple[pd.DataFrame, dict[str, Any]]:
        apache_rows: list[dict[str, Any]] = []
        generic_rows: list[dict[str, Any]] = []
        non_empty_lines = 0
        apache_like_lines = 0

        for index, line in enumerate(decoded.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            non_empty_lines += 1
            apache_row = self._parse_apache_log_line(index, stripped)
            if apache_row["parse_status"] in {"full", "partial"}:
                apache_like_lines += 1
            apache_rows.append(apache_row)
            generic_rows.append(self._parse_generic_log_line(index, stripped))

        apache_ratio = (apache_like_lines / non_empty_lines) if non_empty_lines else 0.0
        if non_empty_lines and apache_ratio >= APACHE_MIN_DETECTION_RATIO:
            return self._finalize_log_result(apache_rows, log_format="apache_error", apache_like_ratio=apache_ratio)
        return self._finalize_log_result(generic_rows, log_format="generic_log", apache_like_ratio=apache_ratio)

    def _finalize_log_result(
        self,
        rows: list[dict[str, Any]],
        log_format: str,
        apache_like_ratio: float,
    ) -> tuple[pd.DataFrame, dict[str, Any]]:
        if not rows:
            return pd.DataFrame(), {}

        dataframe = pd.DataFrame(rows)
        full_count = int((dataframe["parse_status"] == "full").sum()) if "parse_status" in dataframe.columns else 0
        partial_count = int((dataframe["parse_status"] == "partial").sum()) if "parse_status" in dataframe.columns else 0
        unparsed_count = int((dataframe["parse_status"] == "unparsed").sum()) if "parse_status" in dataframe.columns else 0
        total = full_count + partial_count + unparsed_count
        success_rate = round((full_count / total), 4) if total else 0.0

        metadata = {
            "log_format": log_format,
            "parse_success_rate": success_rate,
            "parsed_lines_count": full_count,
            "partial_lines_count": partial_count,
            "unparsed_lines_count": unparsed_count,
            "total_lines": total,
            "apache_like_ratio": round(apache_like_ratio, 4),
        }
        return dataframe, metadata

    def _parse_apache_log_line(self, line_number: int, raw_line: str) -> dict[str, Any]:
        row = {
            "line_number": line_number,
            "timestamp": "",
            "level": "",
            "client_ip": "",
            "message": raw_line,
            "raw_line": raw_line,
            "parse_status": "unparsed",
        }

        full_match = APACHE_FULL_PATTERN.match(raw_line)
        if full_match:
            row.update(
                {
                    "timestamp": full_match.group("timestamp").strip(),
                    "level": self._normalize_level(full_match.group("level")),
                    "client_ip": self._extract_ip(full_match.group("client_ip") or ""),
                    "message": (full_match.group("message") or "").strip(),
                    "parse_status": "full",
                }
            )
            return row

        bracket_matches = list(APACHE_BRACKET_PATTERN.finditer(raw_line))
        if not bracket_matches:
            return row

        consumed_until = 0
        parsed_any = False
        for idx, match in enumerate(bracket_matches):
            token = match.group("token").strip()
            consumed_until = match.end()
            if idx == 0 and token:
                row["timestamp"] = token
                parsed_any = True
                continue

            client_match = CLIENT_TOKEN_PATTERN.match(token)
            if client_match:
                row["client_ip"] = self._extract_ip(client_match.group("client_ip"))
                parsed_any = True
                continue

            level_match = APACHE_LEVEL_PATTERN.search(token)
            if level_match and not row["level"]:
                row["level"] = self._normalize_level(level_match.group(1))
                parsed_any = True

        remainder = raw_line[consumed_until:].strip() if consumed_until else raw_line
        if remainder:
            row["message"] = remainder
            parsed_any = True

        if row["timestamp"] and row["level"] and row["message"]:
            row["parse_status"] = "full"
        elif parsed_any:
            row["parse_status"] = "partial"
        return row

    def _parse_generic_log_line(self, line_number: int, raw_line: str) -> dict[str, Any]:
        match = LOG_PATTERN.match(raw_line)
        client_ip = self._extract_ip(raw_line)
        timestamp = (match.group("timestamp") or "").strip() if match else ""
        level = self._normalize_level(match.group("level") or "") if match else ""
        message = (match.group("message") or raw_line).strip() if match else raw_line
        parse_status = "full" if (timestamp or level or client_ip) else "partial"
        return {
            "line_number": line_number,
            "timestamp": timestamp,
            "level": level,
            "client_ip": client_ip,
            "message": message,
            "raw_line": raw_line,
            "parse_status": parse_status,
        }

    def _try_parse_json(self, decoded: str) -> Any | None:
        try:
            return json.loads(decoded)
        except json.JSONDecodeError:
            return None

    def _try_parse_jsonl(self, decoded: str) -> list[dict[str, Any]] | None:
        rows: list[dict[str, Any]] = []
        for line in decoded.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError:
                return None
            if not isinstance(payload, dict):
                return None
            rows.append(payload)
        return rows or None

    def _try_parse_csv(self, decoded: str) -> Optional[pd.DataFrame]:
        if "," not in decoded:
            return None
        first_line = decoded.split("\n")[0].strip()
        if len(first_line) > 120 or first_line.startswith(("*", "#", "-", ">", "/")):
            return None
        try:
            dataframe = pd.read_csv(io.StringIO(decoded))
        except Exception:
            return None
        if dataframe.empty or len(dataframe.columns) <= 1 or len(dataframe) < 2:
            return None
        return dataframe

    def _normalize_level(self, raw_level: str) -> str:
        cleaned = raw_level.strip().strip("[]")
        if not cleaned:
            return ""
        match = APACHE_LEVEL_PATTERN.search(cleaned)
        return match.group(1).upper() if match else cleaned.upper()

    def _extract_ip(self, value: str) -> str:
        match = IPV4_PATTERN.search(value or "")
        return match.group(0) if match else ""
