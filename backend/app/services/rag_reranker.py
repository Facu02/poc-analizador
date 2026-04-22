from __future__ import annotations

import logging
from functools import lru_cache

from app.models.schemas import RagChunkScore, RagQualityLevel, RagQualityReport, RetrievedContext

log = logging.getLogger(__name__)


@lru_cache(maxsize=4)
def _load_cross_encoder(model_name: str):
    from sentence_transformers import CrossEncoder

    return CrossEncoder(model_name)


def _quality_level_from_rerank(
    max_rerank: float | None,
    min_rerank: float | None,
    avg_cosine: float,
    *,
    rerank_applied: bool,
) -> RagQualityLevel:
    if rerank_applied and max_rerank is not None and min_rerank is not None:
        spread = max_rerank - min_rerank
        if spread >= 0.05:
            if max_rerank >= 2.5:
                return "high"
            if max_rerank >= 0.0:
                return "medium"
            return "low"
    if avg_cosine >= 0.50:
        return "high"
    if avg_cosine >= 0.40:
        return "medium"
    return "low"


class CrossEncoderReranker:
    def __init__(self, model_name: str) -> None:
        self.model_name = model_name

    def rerank(self, query: str, contexts: list[RetrievedContext]) -> list[RetrievedContext]:
        if not contexts:
            return []
        try:
            model = _load_cross_encoder(self.model_name)
            pairs = [[query, c.excerpt] for c in contexts]
            raw_scores = model.predict(pairs)
            scored: list[RetrievedContext] = []
            for ctx, s in zip(contexts, raw_scores, strict=True):
                scored.append(ctx.model_copy(update={"rerank_score": float(s)}))
            scored.sort(key=lambda c: c.rerank_score or 0.0, reverse=True)
            return scored
        except Exception as exc:
            log.warning(
                "Re-rank local omitido (se usa solo el orden del índice vectorial). Modelo=%s error=%s",
                self.model_name,
                exc,
            )
            return [
                c.model_copy(update={"rerank_score": None})
                for c in sorted(contexts, key=lambda x: x.relevance_score, reverse=True)
            ]


def build_rag_quality_report(
    *,
    query: str,
    ordered: list[RetrievedContext],
    final: list[RetrievedContext],
    rerank_enabled: bool,
    rerank_model: str | None,
    rerank_applied: bool,
) -> RagQualityReport:
    final_keys = {(f.excerpt[:280], f.page_start, f.title) for f in final}
    rscores = [c.rerank_score for c in ordered if c.rerank_score is not None]
    min_r = min(rscores) if rscores else None
    max_r = max(rscores) if rscores else None
    spread = (max_r - min_r) if max_r is not None and min_r is not None else None
    eps = 1e-9
    rel_map: dict[int, float | None] = {}
    if spread is not None and spread > eps:
        for i, c in enumerate(ordered):
            if c.rerank_score is None:
                rel_map[i] = None
            else:
                rel_map[i] = (c.rerank_score - min_r) / (spread + eps)
    else:
        for i, c in enumerate(ordered):
            rel_map[i] = 0.5 if c.rerank_score is not None else None

    chunks: list[RagChunkScore] = []
    for i, c in enumerate(ordered, start=1):
        key = (c.excerpt[:280], c.page_start, c.title)
        passed = key in final_keys
        idx = i - 1
        chunks.append(
            RagChunkScore(
                title=c.title,
                section=(c.section_title or "")[:500],
                page_start=c.page_start,
                page_end=c.page_end,
                cosine_score=c.relevance_score,
                rerank_score=c.rerank_score,
                rerank_relative=rel_map.get(idx),
                final_rank=i,
                passed=passed,
            )
        )
    avg_cos = sum(c.relevance_score for c in ordered) / len(ordered) if ordered else 0.0
    avg_r = sum(rscores) / len(rscores) if rscores else None
    return RagQualityReport(
        query=query,
        retrieved_raw=len(ordered),
        retrieved_passed=len(final),
        avg_cosine_score=round(avg_cos, 6),
        avg_rerank_score=round(avg_r, 6) if avg_r is not None else None,
        rerank_logit_spread=round(spread, 6) if spread is not None else None,
        quality_level=_quality_level_from_rerank(max_r, min_r, avg_cos, rerank_applied=rerank_applied),
        rerank_enabled=rerank_enabled,
        rerank_model=rerank_model if rerank_applied else None,
        chunks=chunks,
    )
