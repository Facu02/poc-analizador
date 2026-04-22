from typing import Any

import pandas as pd

from app.models.schemas import ProfileSummary


class DataProfiler:
    def build_profile(
        self,
        dataframe: pd.DataFrame | None,
        raw_text: str,
        parse_metadata: dict[str, Any] | None = None,
    ) -> ProfileSummary:
        parse_metadata = parse_metadata or {}
        if dataframe is None or dataframe.empty:
            notes = []
            if raw_text:
                notes.append(f"Text length: {len(raw_text)} characters")
                notes.append(f"Line count: {len(raw_text.splitlines())}")
            else:
                notes.append("No structured data detected.")
            notes.extend(self._parse_notes(parse_metadata))
            return ProfileSummary(
                notes=notes,
                log_format=parse_metadata.get("log_format"),
                parse_success_rate=parse_metadata.get("parse_success_rate"),
                unparsed_lines_count=int(parse_metadata.get("unparsed_lines_count", 0) or 0),
                parsed_lines_count=int(parse_metadata.get("parsed_lines_count", 0) or 0),
                partial_lines_count=int(parse_metadata.get("partial_lines_count", 0) or 0),
                parse_notes=self._parse_notes(parse_metadata),
            )

        safe_df = dataframe.copy()
        safe_df.columns = [str(column) for column in safe_df.columns]
        row_count = int(len(safe_df))
        missing = {column: int(value) for column, value in safe_df.isna().sum().to_dict().items()}
        numeric_stats = self._numeric_stats(safe_df)
        unique_counts: dict[str, int] = {}
        high_cardinality: list[str] = []
        for column in safe_df.columns:
            col_dtype = safe_df[column].dtype
            if pd.api.types.is_object_dtype(col_dtype) or pd.api.types.is_string_dtype(col_dtype):
                nu = int(safe_df[column].nunique(dropna=True))
                unique_counts[str(column)] = nu
                if row_count > 0 and nu >= 5 and nu / row_count >= 0.9:
                    high_cardinality.append(str(column))

        high_missing = [
            str(column)
            for column, count in missing.items()
            if row_count > 0 and count / row_count >= 0.3
        ]

        log_levels: dict[str, int] = {}
        if "level" in safe_df.columns:
            series = safe_df["level"].astype(str).str.strip().str.upper()
            series = series[series != ""]
            if not series.empty:
                log_levels = series.value_counts().head(12).to_dict()

        datetime_candidate = self._detect_datetime_column(safe_df)
        parse_notes = self._parse_notes(parse_metadata)

        return ProfileSummary(
            row_count=row_count,
            column_count=int(len(safe_df.columns)),
            columns=list(safe_df.columns),
            dtypes={column: str(dtype) for column, dtype in safe_df.dtypes.items()},
            missing_values=missing,
            sample_rows=self._sanitize_records(safe_df.head(5).to_dict(orient="records")),
            notes=self._build_notes(safe_df) + parse_notes,
            numeric_column_stats=numeric_stats,
            high_cardinality_columns=high_cardinality,
            columns_high_missing_ratio=high_missing,
            column_unique_counts=unique_counts,
            log_level_distribution=log_levels,
            datetime_column_candidate=datetime_candidate,
            log_format=parse_metadata.get("log_format"),
            parse_success_rate=parse_metadata.get("parse_success_rate"),
            unparsed_lines_count=int(parse_metadata.get("unparsed_lines_count", 0) or 0),
            parsed_lines_count=int(parse_metadata.get("parsed_lines_count", 0) or 0),
            partial_lines_count=int(parse_metadata.get("partial_lines_count", 0) or 0),
            parse_notes=parse_notes,
        )

    def _detect_datetime_column(self, dataframe: pd.DataFrame) -> str | None:
        for column in dataframe.columns:
            converted = pd.to_datetime(dataframe[column], errors="coerce")
            valid_ratio = float(converted.notna().mean())
            if valid_ratio >= 0.8:
                return str(column)
        return None

    def _numeric_stats(self, dataframe: pd.DataFrame) -> dict[str, dict[str, Any]]:
        stats: dict[str, dict[str, Any]] = {}
        for column in dataframe.select_dtypes(include=["number"]).columns:
            series = dataframe[column].dropna()
            if series.empty:
                continue
            col = str(column)
            try:
                stats[col] = {
                    "min": float(series.min()),
                    "max": float(series.max()),
                    "mean": float(series.mean()),
                    "std": float(series.std()) if len(series) > 1 else 0.0,
                    "p25": float(series.quantile(0.25)),
                    "p50": float(series.quantile(0.5)),
                    "p75": float(series.quantile(0.75)),
                    "p95": float(series.quantile(0.95)),
                }
            except (TypeError, ValueError):
                continue
        return stats

    def _build_notes(self, dataframe: pd.DataFrame) -> list[str]:
        notes = [f"Detected {len(dataframe)} rows and {len(dataframe.columns)} columns."]
        numeric_columns = dataframe.select_dtypes(include=["number"]).columns.tolist()
        if numeric_columns:
            notes.append(f"Numeric columns: {', '.join(map(str, numeric_columns))}")
        object_columns = dataframe.select_dtypes(include=["object", "string"]).columns.tolist()
        if object_columns:
            notes.append(f"Text-like columns: {', '.join(map(str, object_columns[:5]))}")
        return notes

    def _parse_notes(self, parse_metadata: dict[str, Any]) -> list[str]:
        if not parse_metadata:
            return []
        notes: list[str] = []
        mapping = parse_metadata.get("schema_mapping")
        if isinstance(mapping, dict) and mapping:
            parts = [f"{k}->{v}" for k, v in mapping.items() if str(v) != "unknown"]
            if parts:
                notes.append("Schema normalized: " + ", ".join(parts))
        log_format = parse_metadata.get("log_format")
        if log_format:
            notes.append(f"Log format detected: {log_format}")
        if parse_metadata.get("parse_success_rate") is not None:
            notes.append(
                "Log parse success rate: "
                f"{float(parse_metadata['parse_success_rate']):.1%} "
                f"(full={int(parse_metadata.get('parsed_lines_count', 0) or 0)}, "
                f"partial={int(parse_metadata.get('partial_lines_count', 0) or 0)}, "
                f"unparsed={int(parse_metadata.get('unparsed_lines_count', 0) or 0)})"
            )
        return notes

    def _sanitize_records(self, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        safe_records: list[dict[str, Any]] = []
        for record in records:
            safe_records.append(
                {
                    str(key): value.isoformat() if hasattr(value, "isoformat") else value
                    for key, value in record.items()
                }
            )
        return safe_records
