from __future__ import annotations

import math
from collections import defaultdict

from app.models.schemas import (
    RiskAssessment,
    RiskDriver,
    RiskLevelLabel,
    ScoreBreakdownLine,
    SecurityFinding,
)

SEVERITY_BASE: dict[str, float] = {
    "critical": 38.0,
    "high": 22.0,
    "medium": 9.0,
    "low": 3.0,
}
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}

VOL_COEF = 5.5
VOL_MAX = 11.0
PER_CODE_CAP = 24.0
DIVERSITY_PER_EXTRA = 3.0
DIVERSITY_MAX = 12.0
CORR_PER_IP = 3.5
CORR_MAX = 16.0
SCALE_MAX = 100.0


def risk_level_from_score(score: float) -> RiskLevelLabel:
    if score >= 75.0:
        return "CRITICAL"
    if score >= 50.0:
        return "HIGH"
    if score >= 25.0:
        return "MEDIUM"
    return "LOW"


def _max_severity(severities: list[str]) -> str:
    return max(severities, key=lambda s: SEVERITY_RANK.get(s, 0))


def _group_by_code(findings: list[SecurityFinding]) -> dict[str, list[tuple[int, SecurityFinding]]]:
    out: dict[str, list[tuple[int, SecurityFinding]]] = defaultdict(list)
    for i, f in enumerate(findings):
        out[f.code].append((i, f))
    return dict(out)


def _ip_code_overlap(by_code: dict[str, list[tuple[int, SecurityFinding]]]) -> int:
    ip_to_codes: dict[str, set[str]] = defaultdict(set)
    for code, items in by_code.items():
        for _idx, f in items:
            for ip in (f.related_ips or [])[:50]:
                ip_to_codes[ip].add(code)
    return sum(1 for codes in ip_to_codes.values() if len(codes) >= 2)


def compute_risk_assessment(findings: list[SecurityFinding]) -> tuple[RiskAssessment, list[float]]:
    n = len(findings)
    contrib = [0.0] * n
    if n == 0:
        return (
            RiskAssessment(
                normalization_notes=["Sin hallazgos heurísticos; score 0."],
            ),
            contrib,
        )

    by_code = _group_by_code(findings)
    per_code_raw: dict[str, float] = {}
    per_code_detail: dict[str, str] = {}
    per_code_title: dict[str, str] = {}
    per_code_sev: dict[str, str] = {}

    for code, items in by_code.items():
        sevs = [f.severity for _, f in items]
        top_sev = _max_severity(sevs)
        total_count = sum(max(1, f.count or 0) for _, f in items)
        base = SEVERITY_BASE.get(top_sev, 0.0)
        vol = min(VOL_MAX, VOL_COEF * math.log1p(float(total_count)))
        pts = min(PER_CODE_CAP, base + vol)
        per_code_raw[code] = pts
        per_code_detail[code] = f"severidad máx {top_sev}, volumen agregado≈{total_count}"
        per_code_title[code] = next((f.title for _, f in items), code)
        per_code_sev[code] = top_sev
        share = pts / len(items)
        for idx, _f in items:
            contrib[idx] = round(share, 2)

    diversity_n = len(by_code)
    diversity_pts = min(DIVERSITY_MAX, DIVERSITY_PER_EXTRA * max(0, diversity_n - 2))

    corr_ips = _ip_code_overlap(by_code)
    correlation_pts = min(CORR_MAX, CORR_PER_IP * float(corr_ips))

    notes: list[str] = [
        f"Cap por código de hallazgo: {PER_CODE_CAP:g} pts.",
        f"Volumen sublineal: min({VOL_MAX:g}, {VOL_COEF:g}·ln(1+conteo_agregado)).",
    ]
    if diversity_pts > 0:
        notes.append(
            f"Bonus diversidad: +{diversity_pts:.1f} por {diversity_n} categorías distintas (cap {DIVERSITY_MAX:g})."
        )
    if correlation_pts > 0:
        notes.append(
            f"Bonus correlación IP: +{correlation_pts:.1f} ({corr_ips} IPs con ≥2 tipos de hallazgo, cap {CORR_MAX:g})."
        )

    subtotal = sum(per_code_raw.values()) + diversity_pts + correlation_pts
    final = round(min(SCALE_MAX, subtotal), 1)
    level = risk_level_from_score(final)

    breakdown: list[ScoreBreakdownLine] = []
    for code, pts in sorted(per_code_raw.items(), key=lambda x: -x[1]):
        breakdown.append(
            ScoreBreakdownLine(
                component=f"hallazgo:{code}",
                points=round(pts, 2),
                detail=per_code_detail[code],
            )
        )
    if diversity_pts > 0:
        breakdown.append(
            ScoreBreakdownLine(
                component="ajuste:diversidad_categorias",
                points=round(diversity_pts, 2),
                detail=f"{diversity_n} códigos distintos (bonus por variedad de señales)",
            )
        )
    if correlation_pts > 0:
        breakdown.append(
            ScoreBreakdownLine(
                component="ajuste:correlacion_por_ip",
                points=round(correlation_pts, 2),
                detail=f"{corr_ips} IPs enlazan múltiples tipos de hallazgo",
            )
        )
    breakdown.append(
        ScoreBreakdownLine(
            component="total:normalizado",
            points=final,
            detail=f"Suma parcial {subtotal:.1f} limitada a escala 0–{SCALE_MAX:g}",
        )
    )

    drivers_sorted = sorted(per_code_raw.items(), key=lambda x: -x[1])[:5]
    top: list[RiskDriver] = [
        RiskDriver(code=c, title=per_code_title[c], points=round(p, 2), severity=per_code_sev[c]) for c, p in drivers_sorted
    ]

    assessment = RiskAssessment(
        risk_score=final,
        risk_level=level,
        score_breakdown=breakdown,
        top_risk_drivers=top,
        normalization_notes=notes,
    )
    return assessment, contrib


def risk_score_from_findings(findings: list[SecurityFinding]) -> float:
    return compute_risk_assessment(findings)[0].risk_score
