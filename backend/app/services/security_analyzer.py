from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any

import pandas as pd

from app.models.schemas import InputType, ProfileSummary, SecurityAnalysisResult, SecurityFinding
from app.services.input_parser import ParsedInput
from app.utils.risk_scoring import risk_score_from_findings

IPV4_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b"
)
SENSITIVE_NAME_PATTERN = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|credential|auth|private[_-]?key)",
    re.IGNORECASE,
)
LARGE_DATASET_ROWS = 10_000
BURST_RATIO = 8.0
MIN_IP_BURST_COUNT = 5
APACHE_PARSE_WARN_THRESHOLD = 0.95

EXPLOIT_PATTERNS = {
    "cmd.exe": re.compile(r"cmd\.exe", re.IGNORECASE),
    "root.exe": re.compile(r"root\.exe", re.IGNORECASE),
    "msadc": re.compile(r"msadc", re.IGNORECASE),
    "/scripts/": re.compile(r"/scripts/", re.IGNORECASE),
    "winnt/system32": re.compile(r"winnt/system32", re.IGNORECASE),
}
PATH_TRAVERSAL_PATTERNS = {
    "../": re.compile(r"\.\./", re.IGNORECASE),
    "..\\": re.compile(r"\.\.\\\\", re.IGNORECASE),
    "..%5c": re.compile(r"\.\.%5c", re.IGNORECASE),
    "..%2f": re.compile(r"\.\.%2f", re.IGNORECASE),
    "%2e": re.compile(r"%2e", re.IGNORECASE),
    "%252e": re.compile(r"%252e", re.IGNORECASE),
    "%c0%af": re.compile(r"%c0%af", re.IGNORECASE),
    "%e0%80%af": re.compile(r"%e0%80%af", re.IGNORECASE),
}
CGI_PROBING_PATTERNS = {
    "awstats": re.compile(r"awstats", re.IGNORECASE),
    "awstats.pl": re.compile(r"awstats\.pl", re.IGNORECASE),
    "/cgi-bin/": re.compile(r"/cgi-bin/", re.IGNORECASE),
    "/stats": re.compile(r"/stats", re.IGNORECASE),
    "_vti_bin": re.compile(r"_vti_bin", re.IGNORECASE),
    "_mem_bin": re.compile(r"_mem_bin", re.IGNORECASE),
    "msadc": re.compile(r"msadc", re.IGNORECASE),
}
MISSING_RESOURCE_PATTERNS = {
    "File does not exist": re.compile(r"file does not exist", re.IGNORECASE),
    "Directory index forbidden": re.compile(r"directory index forbidden", re.IGNORECASE),
    "script not found or unable to stat": re.compile(r"script not found or unable to stat", re.IGNORECASE),
}


class SecurityAnalyzer:
    def analyze(self, parsed: ParsedInput, profile: ProfileSummary) -> SecurityAnalysisResult:
        findings: list[SecurityFinding] = []
        df = parsed.dataframe
        input_type: InputType = parsed.input_type

        if profile.row_count >= LARGE_DATASET_ROWS:
            findings.append(
                self._finding(
                    finding_type="dataset_scale",
                    code="large_dataset",
                    severity="low",
                    title="Dataset grande",
                    description=f"Hay {profile.row_count} filas; conviene muestrear o agregar en herramientas fuera del LLM.",
                    evidence={"row_count": profile.row_count},
                    count=profile.row_count,
                )
            )

        for column in profile.columns_high_missing_ratio:
            findings.append(
                self._finding(
                    finding_type="data_quality",
                    code="high_missing",
                    severity="medium",
                    title="Muchos valores faltantes",
                    description="Mas del 30% de valores nulos en la columna; puede indicar calidad de datos o campos opcionales sensibles.",
                    field=column,
                    evidence={"missing": profile.missing_values.get(column, 0), "rows": profile.row_count},
                    count=int(profile.missing_values.get(column, 0) or 0),
                )
            )

        for column in profile.high_cardinality_columns:
            findings.append(
                self._finding(
                    finding_type="data_shape",
                    code="high_cardinality",
                    severity="low",
                    title="Alta cardinalidad",
                    description="Muchos valores unicos respecto al total de filas; posible identificador o dimension de alta entropia.",
                    field=column,
                    evidence={"unique": profile.column_unique_counts.get(column)},
                    count=int(profile.column_unique_counts.get(column) or 0),
                )
            )

        findings.extend(self._sensitive_columns(profile))
        findings.extend(self._log_level_risks(profile, input_type))

        if df is not None and not df.empty:
            findings.extend(self._apache_parse_quality(profile))
            findings.extend(self._specific_log_heuristics(df, profile, input_type))
            findings.extend(self._ip_analysis(df, profile))
            findings.extend(self._numeric_outliers(df, profile))
            findings.extend(self._temporal_bursts(df, profile))

        return SecurityAnalysisResult(findings=findings, risk_score=risk_score_from_findings(findings))

    def _finding(
        self,
        finding_type: str,
        code: str,
        severity: str,
        title: str,
        description: str,
        field: str | None = None,
        evidence: dict[str, Any] | None = None,
        count: int = 0,
        related_ips: list[str] | None = None,
        related_patterns: list[str] | None = None,
    ) -> SecurityFinding:
        return SecurityFinding(
            code=code,
            type=finding_type,
            severity=severity,
            title=title,
            detail=description,
            description=description,
            field=field,
            evidence=evidence or {},
            count=count,
            related_ips=related_ips or [],
            related_patterns=related_patterns or [],
        )

    def _sensitive_columns(self, profile: ProfileSummary) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for column in profile.columns:
            if SENSITIVE_NAME_PATTERN.search(column):
                out.append(
                    self._finding(
                        finding_type="sensitive_column",
                        code="sensitive_column_name",
                        severity="high",
                        title="Posible dato sensible en nombre de columna",
                        description="El nombre sugiere secretos, credenciales o tokens; revisar exposicion y enmascarado.",
                        field=column,
                    )
                )
        return out

    def _log_level_risks(self, profile: ProfileSummary, input_type: InputType) -> list[SecurityFinding]:
        if input_type != "log" and not profile.log_level_distribution:
            return []
        dist = profile.log_level_distribution
        if not dist:
            return []
        total = sum(dist.values())
        if total == 0:
            return []
        err_like = sum(count for level, count in dist.items() if level in ("ERROR", "CRITICAL", "FATAL", "ERR", "ALERT"))
        ratio = err_like / total
        out: list[SecurityFinding] = []
        if ratio >= 0.15:
            out.append(
                self._finding(
                    finding_type="error_rate",
                    code="elevated_error_rate",
                    severity="high",
                    title="Muchos eventos de error en logs",
                    description=f"{ratio:.1%} de lineas con nivel ERROR/CRITICAL/FATAL/ALERT.",
                    field="level",
                    evidence={"distribution": dist, "error_like_count": err_like, "total": total},
                    count=err_like,
                )
            )
        elif ratio >= 0.05:
            out.append(
                self._finding(
                    finding_type="error_rate",
                    code="moderate_error_rate",
                    severity="medium",
                    title="Tasa moderada de errores",
                    description=f"{ratio:.1%} de lineas con nivel ERROR/CRITICAL/FATAL/ALERT.",
                    field="level",
                    evidence={"distribution": dist, "error_like_count": err_like, "total": total},
                    count=err_like,
                )
            )
        return out

    def _apache_parse_quality(self, profile: ProfileSummary) -> list[SecurityFinding]:
        if profile.log_format != "apache_error":
            return []
        if profile.parse_success_rate is None:
            return []
        if profile.parse_success_rate >= APACHE_PARSE_WARN_THRESHOLD and profile.unparsed_lines_count == 0:
            return []
        severity = "medium" if profile.parse_success_rate < 0.8 else "low"
        return [
            self._finding(
                finding_type="apache_parse_quality_issue",
                code="apache_parse_quality_issue",
                severity=severity,
                title="Calidad de parseo Apache imperfecta",
                description=(
                    f"El parser Apache resolvio completamente {profile.parse_success_rate:.1%} de las lineas; "
                    f"quedaron {profile.unparsed_lines_count} sin parsear y {profile.partial_lines_count} parciales."
                ),
                evidence={
                    "log_format": profile.log_format,
                    "parse_success_rate": profile.parse_success_rate,
                    "unparsed_lines_count": profile.unparsed_lines_count,
                    "partial_lines_count": profile.partial_lines_count,
                    "parse_notes": profile.parse_notes,
                },
                count=profile.unparsed_lines_count + profile.partial_lines_count,
            )
        ]

    def _specific_log_heuristics(
        self,
        df: pd.DataFrame,
        profile: ProfileSummary,
        input_type: InputType,
    ) -> list[SecurityFinding]:
        if input_type != "log":
            return []

        searchable = self._searchable_frame(df)
        if searchable.empty:
            return []

        out: list[SecurityFinding] = []
        category_hits: dict[str, pd.Series] = {}

        rule_sets = [
            (
                "exploit_attempt",
                "exploit_attempt",
                "high",
                "Intentos de exploit / probing Windows CGI",
                "Se detectaron requests o mensajes compatibles con cmd.exe, root.exe, MSADC, /scripts/ o winnt/system32.",
                EXPLOIT_PATTERNS,
            ),
            (
                "path_traversal",
                "path_traversal",
                "high",
                "Indicadores de path traversal",
                "Se detectaron patrones de traversal directo o codificado, incluyendo ../, %2e, %252e y variantes Unicode/overlong.",
                PATH_TRAVERSAL_PATTERNS,
            ),
            (
                "cgi_probing",
                "cgi_probing",
                "medium",
                "Probing sobre CGI / AWStats",
                "Se observaron requests de enumeracion o probing hacia awstats, cgi-bin, _vti_bin, _mem_bin o rutas similares.",
                CGI_PROBING_PATTERNS,
            ),
            (
                "missing_resource_scan",
                "missing_resource_scan",
                "medium",
                "Scanning repetido sobre recursos inexistentes",
                "Hay repeticion de errores tipicos de scanning como File does not exist, Directory index forbidden o script not found.",
                MISSING_RESOURCE_PATTERNS,
            ),
        ]

        for finding_type, code, severity, title, description, patterns in rule_sets:
            finding, mask = self._pattern_family_finding(searchable, finding_type, code, severity, title, description, patterns)
            if finding:
                out.append(finding)
                category_hits[finding_type] = mask

        out.extend(self._burst_and_scanning_findings(searchable, profile, category_hits))
        return out

    def _pattern_family_finding(
        self,
        searchable: pd.DataFrame,
        finding_type: str,
        code: str,
        severity: str,
        title: str,
        description: str,
        patterns: dict[str, re.Pattern[str]],
    ) -> tuple[SecurityFinding | None, pd.Series]:
        matched_patterns: list[str] = []
        masks: list[pd.Series] = []
        for name, pattern in patterns.items():
            mask = searchable["search_blob"].str.contains(pattern, na=False, regex=True)
            if mask.any():
                matched_patterns.append(name)
                masks.append(mask)

        if not masks:
            return None, pd.Series(False, index=searchable.index)

        combined = masks[0].copy()
        for extra in masks[1:]:
            combined = combined | extra
        subset = searchable.loc[combined]
        related_ips = self._top_values(subset["client_ip"], limit=5)
        evidence = {
            "top_examples": subset["raw_line"].head(5).tolist(),
            "top_levels": subset["level"].replace("", pd.NA).dropna().value_counts().head(5).to_dict(),
            "top_client_ips": subset["client_ip"].replace("", pd.NA).dropna().value_counts().head(5).to_dict(),
        }
        return (
            self._finding(
                finding_type=finding_type,
                code=code,
                severity=severity,
                title=title,
                description=description,
                evidence=evidence,
                count=int(len(subset)),
                related_ips=related_ips,
                related_patterns=matched_patterns,
            ),
            combined,
        )

    def _burst_and_scanning_findings(
        self,
        searchable: pd.DataFrame,
        profile: ProfileSummary,
        category_hits: dict[str, pd.Series],
    ) -> list[SecurityFinding]:
        if "client_ip" not in searchable.columns:
            return []
        valid_ips = searchable[searchable["client_ip"] != ""].copy()
        if valid_ips.empty:
            return []

        out: list[SecurityFinding] = []
        per_ip = valid_ips["client_ip"].value_counts()
        suspicious_by_ip: defaultdict[str, set[str]] = defaultdict(set)
        for finding_type, mask in category_hits.items():
            ips = valid_ips.loc[mask.reindex(valid_ips.index, fill_value=False), "client_ip"]
            for ip in ips.dropna().tolist():
                if ip:
                    suspicious_by_ip[ip].add(finding_type)

        multi_signal = {ip: sorted(types) for ip, types in suspicious_by_ip.items() if len(types) >= 2}

        timestamps = pd.to_datetime(valid_ips.get("timestamp"), errors="coerce")
        valid_ips = valid_ips.assign(parsed_timestamp=timestamps)
        timed = valid_ips.dropna(subset=["parsed_timestamp"]).copy()
        burst_examples: dict[str, int] = {}
        if not timed.empty:
            timed["minute_bucket"] = timed["parsed_timestamp"].dt.floor("min")
            per_ip_minute = timed.groupby(["client_ip", "minute_bucket"]).size().sort_values(ascending=False)
            burst_rows = per_ip_minute[per_ip_minute >= MIN_IP_BURST_COUNT]
            burst_examples = {f"{ip} @ {bucket}": int(count) for (ip, bucket), count in burst_rows.head(5).items()}

        if not per_ip.empty and (burst_examples or multi_signal):
            top_ips = per_ip.head(5).to_dict()
            severity = "high" if any(count >= 20 for count in per_ip.head(5).tolist()) or burst_examples else "medium"
            out.append(
                self._finding(
                    finding_type="ip_burst_activity",
                    code="ip_burst_activity",
                    severity=severity,
                    title="Actividad repetida o burst por IP",
                    description=(
                        "Se detectaron IPs con muchos errores, rafagas temporales o multiples tipos de intentos sospechosos."
                    ),
                    evidence={
                        "top_talkers": {ip: int(count) for ip, count in top_ips.items()},
                        "burst_examples": burst_examples,
                        "multi_signal_ips": multi_signal,
                        "log_format": profile.log_format,
                    },
                    count=int(sum(top_ips.values())),
                    related_ips=list(top_ips.keys()),
                    related_patterns=sorted({pattern for patterns in multi_signal.values() for pattern in patterns}),
                )
            )

        return out

    def _ip_analysis(self, df: pd.DataFrame, profile: ProfileSummary) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        name_hints = re.compile(r"(ip|addr|host|client|source|remote)", re.IGNORECASE)
        for column in df.columns:
            col = str(column)
            series = df[col].astype(str)
            sample = series.head(200)
            if name_hints.search(col) or sample.str.contains(IPV4_PATTERN, regex=True).any():
                matches = series[series.str.contains(IPV4_PATTERN, regex=True, na=False)]
                if matches.empty:
                    continue
                top = matches.value_counts().head(5)
                out.append(
                    self._finding(
                        finding_type="ip_distribution",
                        code="ip_top_talkers",
                        severity="medium",
                        title="IPs frecuentes",
                        description="Distribucion de direcciones IPv4 en columna candidata.",
                        field=col,
                        evidence={"top_ips": top.to_dict(), "distinct_ips": int(matches.nunique())},
                        count=int(len(matches)),
                        related_ips=list(top.index[:5]),
                    )
                )
                break
        return out

    def _numeric_outliers(self, df: pd.DataFrame, profile: ProfileSummary) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for col, stats in profile.numeric_column_stats.items():
            if col not in df.columns:
                continue
            mean = stats.get("mean")
            std = stats.get("std")
            if mean is None or std is None or std == 0:
                continue
            series = pd.to_numeric(df[col], errors="coerce").dropna()
            if series.empty:
                continue
            z = (series - float(mean)) / float(std)
            mask = z.abs() > 3
            if not mask.any():
                continue
            top = z[mask].abs().nlargest(5)
            examples = {str(series.loc[idx]): float(z.loc[idx]) for idx in top.index}
            out.append(
                self._finding(
                    finding_type="numeric_outlier",
                    code="numeric_outliers",
                    severity="low",
                    title="Outliers numericos",
                    description="Valores fuera de ~3 desviaciones estandar respecto a la media de la columna.",
                    field=col,
                    evidence={"examples": examples},
                    count=int(mask.sum()),
                )
            )
        return out

    def _temporal_bursts(self, df: pd.DataFrame, profile: ProfileSummary) -> list[SecurityFinding]:
        col = profile.datetime_column_candidate
        if not col or col not in df.columns:
            return []
        ts = pd.to_datetime(df[col], errors="coerce")
        valid = ts.notna()
        if valid.sum() < 10:
            return []
        floors = ts[valid].dt.floor("min")
        counts = floors.value_counts()
        if counts.empty:
            return []
        median = float(counts.median())
        if median <= 0:
            return []
        peak = counts.max()
        if float(peak) < median * BURST_RATIO:
            return []
        peak_times = counts.nlargest(3).to_dict()
        return [
            self._finding(
                finding_type="temporal_burst",
                code="temporal_burst",
                severity="medium",
                title="Posible rafaga temporal",
                description="Picos de eventos por minuto respecto a la mediana; revisar incidente o actividad anomala.",
                field=col,
                evidence={
                    "per_minute_peak": int(peak),
                    "median_per_minute": median,
                    "top_minutes": {str(k): int(v) for k, v in peak_times.items()},
                },
                count=int(peak),
            )
        ]

    def _searchable_frame(self, df: pd.DataFrame) -> pd.DataFrame:
        frame = df.copy()
        for column in ("message", "raw_line", "client_ip", "level", "timestamp"):
            if column not in frame.columns:
                frame[column] = ""
            frame[column] = frame[column].fillna("").astype(str)
        frame["search_blob"] = (
            frame["message"] + " " + frame["raw_line"] + " " + frame["client_ip"] + " " + frame["level"]
        )
        return frame

    def _top_values(self, series: pd.Series, limit: int = 5) -> list[str]:
        cleaned = series.replace("", pd.NA).dropna()
        if cleaned.empty:
            return []
        return cleaned.value_counts().head(limit).index.tolist()
