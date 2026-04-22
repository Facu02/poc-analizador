from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import boto3
import chromadb
from pypdf import PdfReader

from app.core.config import Settings, get_settings
from app.models.schemas import InitialAgentState, RagQualityReport, RetrievedContext
from app.services.rag_reranker import CrossEncoderReranker, build_rag_quality_report

log = logging.getLogger(__name__)

DBIR_SOURCE_NAME = "Verizon DBIR 2025"
PROGRESS_FILENAME = "dbir_index_progress.json"


@dataclass(frozen=True)
class DocumentParagraph:
    text: str
    page: int
    heading: str | None = None


@dataclass(frozen=True)
class DBIRChunk:
    chunk_id: str
    text: str
    page_start: int
    page_end: int
    section_title: str
    token_estimate: int
    document_hash: str
    source_url: str


@dataclass(frozen=True)
class DBIRIndexSummary:
    source_url: str
    cached_pdf_path: str
    document_hash: str
    page_count: int
    chunk_count: int
    estimated_tokens: int
    estimated_cost_usd: float
    collection_name: str
    persist_dir: str
    progress_file: str
    status: str


def _estimate_tokens(text: str, chars_per_token: float) -> int:
    if not text:
        return 0
    return max(1, int(len(text) / max(chars_per_token, 1.0)))


def _normalize_line(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip().lower())


def _is_heading(line: str) -> bool:
    clean = line.strip()
    if not clean or len(clean) > 120:
        return False
    if clean.endswith(".") or clean.endswith(":"):
        return False
    alpha_count = sum(ch.isalpha() for ch in clean)
    if alpha_count < 4:
        return False
    if clean.upper() == clean:
        return True
    words = clean.split()
    titleish = sum(1 for word in words if word[:1].isupper())
    return titleish >= max(1, len(words) - 2)


def _trim_excerpt(text: str, max_chars: int = 900) -> str:
    collapsed = re.sub(r"\s+", " ", text).strip()
    if len(collapsed) <= max_chars:
        return collapsed
    return collapsed[: max_chars - 3].rstrip() + "..."


class TitanEmbedder:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self._ensure_aws_env()
        session_kwargs: dict[str, Any] = {}
        if self.settings.aws_profile:
            session_kwargs["profile_name"] = self.settings.aws_profile
        session = boto3.Session(**session_kwargs) if session_kwargs else boto3.Session()
        self.client = session.client("bedrock-runtime", region_name=self.settings.aws_region)

    def embed_text(self, text: str) -> tuple[list[float], int]:
        payload = {
            "inputText": text,
            "dimensions": self.settings.rag_embedding_dimension,
            "normalize": self.settings.rag_embedding_normalize,
        }
        response = self.client.invoke_model(
            modelId=self.settings.rag_embedding_model_id,
            body=json.dumps(payload),
        )
        body = json.loads(response["body"].read())
        embedding = body.get("embedding")
        if not isinstance(embedding, list):
            raise ValueError("Titan response did not include an embedding vector.")
        token_count = int(body.get("inputTextTokenCount") or 0)
        return [float(value) for value in embedding], token_count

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


class DBIRIndexer:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.persist_dir = Path(self.settings.rag_persist_dir).resolve()
        self.cache_dir = Path(self.settings.rag_cache_dir).resolve()
        self.persist_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.progress_file = self.cache_dir / PROGRESS_FILENAME
        self.client = chromadb.PersistentClient(path=str(self.persist_dir))
        self.embedder = TitanEmbedder(self.settings)

    def index(self, *, dry_run: bool = False, force: bool = False, rebuild: bool = False) -> DBIRIndexSummary:
        pdf_path = self._download_pdf()
        document_hash = self._hash_file(pdf_path)
        paragraphs, page_count = self._extract_paragraphs(pdf_path)
        chunks = self._build_chunks(paragraphs, document_hash=document_hash)
        estimated_tokens = sum(chunk.token_estimate for chunk in chunks)
        estimated_cost_usd = 0.0

        summary = DBIRIndexSummary(
            source_url=self.settings.rag_source_url,
            cached_pdf_path=str(pdf_path),
            document_hash=document_hash,
            page_count=page_count,
            chunk_count=len(chunks),
            estimated_tokens=estimated_tokens,
            estimated_cost_usd=estimated_cost_usd,
            collection_name=self.settings.rag_collection_name,
            persist_dir=str(self.persist_dir),
            progress_file=str(self.progress_file),
            status="dry_run" if dry_run else "ready",
        )
        if dry_run:
            self._write_progress(
                {
                    "status": "dry_run",
                    "document_hash": document_hash,
                    "page_count": page_count,
                    "chunk_count": len(chunks),
                    "estimated_tokens": estimated_tokens,
                    "estimated_cost_usd": estimated_cost_usd,
                }
            )
            return summary

        collection = self._prepare_collection(rebuild=rebuild)
        if self._is_document_indexed(collection, document_hash=document_hash) and not force:
            self._write_progress(
                {
                    "status": "skipped_existing",
                    "document_hash": document_hash,
                    "chunk_count": len(chunks),
                    "completed_chunks": len(chunks),
                }
            )
            return DBIRIndexSummary(**{**asdict(summary), "status": "skipped_existing"})

        if force:
            self._delete_source_chunks(collection)

        existing_ids = set(collection.get(include=[], where={"document_hash": document_hash}).get("ids", []))
        self._write_progress(
            {
                "status": "running",
                "document_hash": document_hash,
                "page_count": page_count,
                "chunk_count": len(chunks),
                "completed_chunks": len(existing_ids),
            }
        )

        inserted = len(existing_ids)
        batch_ids: list[str] = []
        batch_documents: list[str] = []
        batch_embeddings: list[list[float]] = []
        batch_metadatas: list[dict[str, Any]] = []

        for chunk in chunks:
            if chunk.chunk_id in existing_ids:
                continue
            embedding, input_tokens = self.embedder.embed_text(chunk.text)
            metadata = {
                "source": DBIR_SOURCE_NAME,
                "source_url": chunk.source_url,
                "page_start": chunk.page_start,
                "page_end": chunk.page_end,
                "section_title": chunk.section_title,
                "chunk_index": int(chunk.chunk_id.rsplit("-", 1)[-1]),
                "document_hash": chunk.document_hash,
                "token_estimate": input_tokens or chunk.token_estimate,
            }
            batch_ids.append(chunk.chunk_id)
            batch_documents.append(chunk.text)
            batch_embeddings.append(embedding)
            batch_metadatas.append(metadata)
            if len(batch_ids) >= 32:
                collection.upsert(
                    ids=batch_ids,
                    documents=batch_documents,
                    embeddings=batch_embeddings,
                    metadatas=batch_metadatas,
                )
                inserted += len(batch_ids)
                self._write_progress(
                    {
                        "status": "running",
                        "document_hash": document_hash,
                        "chunk_count": len(chunks),
                        "completed_chunks": inserted,
                    }
                )
                batch_ids, batch_documents, batch_embeddings, batch_metadatas = [], [], [], []

        if batch_ids:
            collection.upsert(
                ids=batch_ids,
                documents=batch_documents,
                embeddings=batch_embeddings,
                metadatas=batch_metadatas,
            )
            inserted += len(batch_ids)

        self._write_progress(
            {
                "status": "completed",
                "document_hash": document_hash,
                "chunk_count": len(chunks),
                "completed_chunks": inserted,
                "estimated_cost_usd": estimated_cost_usd,
            }
        )
        return DBIRIndexSummary(**{**asdict(summary), "status": "completed"})

    def _download_pdf(self) -> Path:
        parsed = urllib.parse.urlparse(self.settings.rag_source_url)
        target = self.cache_dir / Path(parsed.path).name
        if target.exists():
            return target
        with urllib.request.urlopen(self.settings.rag_source_url) as response:
            target.write_bytes(response.read())
        return target

    def _hash_file(self, path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _extract_paragraphs(self, pdf_path: Path) -> tuple[list[DocumentParagraph], int]:
        reader = PdfReader(str(pdf_path))
        raw_pages: list[list[str]] = []
        for page in reader.pages:
            text = page.extract_text() or ""
            lines = [line.strip() for line in text.splitlines()]
            raw_pages.append(lines)

        cleaned_pages = self._strip_repeated_lines(raw_pages)
        paragraphs: list[DocumentParagraph] = []
        for page_number, lines in enumerate(cleaned_pages, start=1):
            current_heading: str | None = None
            paragraph_lines: list[str] = []
            for line in lines + [""]:
                if not line.strip():
                    paragraph = " ".join(part.strip() for part in paragraph_lines if part.strip()).strip()
                    paragraph_lines = []
                    if not paragraph:
                        continue
                    if _is_heading(paragraph):
                        current_heading = paragraph
                        continue
                    paragraphs.append(
                        DocumentParagraph(
                            text=paragraph,
                            page=page_number,
                            heading=current_heading,
                        )
                    )
                    continue
                paragraph_lines.append(line)
        return paragraphs, len(reader.pages)

    def _strip_repeated_lines(self, pages: list[list[str]]) -> list[list[str]]:
        first_counts: dict[str, int] = {}
        last_counts: dict[str, int] = {}
        for lines in pages:
            non_empty = [line for line in lines if line.strip()]
            if not non_empty:
                continue
            first = _normalize_line(non_empty[0])
            last = _normalize_line(non_empty[-1])
            if first:
                first_counts[first] = first_counts.get(first, 0) + 1
            if last:
                last_counts[last] = last_counts.get(last, 0) + 1

        threshold = max(5, len(pages) // 4)
        repeated_first = {line for line, count in first_counts.items() if count >= threshold}
        repeated_last = {line for line, count in last_counts.items() if count >= threshold}

        cleaned: list[list[str]] = []
        for lines in pages:
            trimmed = [line for line in lines]
            while trimmed and _normalize_line(trimmed[0]) in repeated_first and len(trimmed[0].strip()) < 120:
                trimmed.pop(0)
            while trimmed and _normalize_line(trimmed[-1]) in repeated_last and len(trimmed[-1].strip()) < 120:
                trimmed.pop()
            cleaned.append(trimmed)
        return cleaned

    def _build_chunks(self, paragraphs: list[DocumentParagraph], *, document_hash: str) -> list[DBIRChunk]:
        chunks: list[DBIRChunk] = []
        current_text = ""
        current_page_start = 0
        current_page_end = 0
        current_heading = ""
        chunk_index = 0
        overlap_chars = int(self.settings.rag_chunk_overlap_tokens * self.settings.rag_estimated_chars_per_token)

        for paragraph in paragraphs:
            paragraph_texts = self._split_long_text(paragraph.text)
            for piece in paragraph_texts:
                prefix = ""
                if paragraph.heading and paragraph.heading != current_heading:
                    prefix = f"Section: {paragraph.heading}\n"
                piece_text = (prefix + piece).strip()
                if not current_text:
                    current_text = piece_text
                    current_page_start = paragraph.page
                    current_page_end = paragraph.page
                    current_heading = paragraph.heading or current_heading
                    continue
                candidate = current_text + "\n\n" + piece_text
                if _estimate_tokens(candidate, self.settings.rag_estimated_chars_per_token) <= self.settings.rag_chunk_target_tokens:
                    current_text = candidate
                    current_page_end = paragraph.page
                    if paragraph.heading:
                        current_heading = paragraph.heading
                    continue
                chunks.append(
                    self._make_chunk(
                        chunk_index=chunk_index,
                        text=current_text,
                        page_start=current_page_start,
                        page_end=current_page_end,
                        section_title=current_heading,
                        document_hash=document_hash,
                    )
                )
                chunk_index += 1
                carry = current_text[-overlap_chars:].strip() if overlap_chars else ""
                current_text = "\n\n".join(part for part in [carry, piece_text] if part).strip()
                current_page_start = current_page_end if carry else paragraph.page
                current_page_end = paragraph.page
                current_heading = paragraph.heading or current_heading

        if current_text:
            chunks.append(
                self._make_chunk(
                    chunk_index=chunk_index,
                    text=current_text,
                    page_start=current_page_start,
                    page_end=current_page_end,
                    section_title=current_heading,
                    document_hash=document_hash,
                )
            )
        return chunks

    def _make_chunk(
        self,
        *,
        chunk_index: int,
        text: str,
        page_start: int,
        page_end: int,
        section_title: str,
        document_hash: str,
    ) -> DBIRChunk:
        chunk_id = f"{document_hash[:16]}-{chunk_index:05d}"
        clean_text = re.sub(r"\n{3,}", "\n\n", text).strip()
        return DBIRChunk(
            chunk_id=chunk_id,
            text=clean_text,
            page_start=page_start,
            page_end=page_end,
            section_title=section_title or "DBIR 2025",
            token_estimate=_estimate_tokens(clean_text, self.settings.rag_estimated_chars_per_token),
            document_hash=document_hash,
            source_url=self.settings.rag_source_url,
        )

    def _split_long_text(self, text: str) -> list[str]:
        max_chars = int(self.settings.rag_chunk_target_tokens * self.settings.rag_estimated_chars_per_token)
        if len(text) <= max_chars:
            return [text]
        words = text.split()
        pieces: list[str] = []
        current: list[str] = []
        for word in words:
            candidate = " ".join([*current, word]).strip()
            if len(candidate) <= max_chars:
                current.append(word)
                continue
            if current:
                pieces.append(" ".join(current).strip())
            current = [word]
        if current:
            pieces.append(" ".join(current).strip())
        return pieces

    def _prepare_collection(self, *, rebuild: bool):
        if rebuild:
            try:
                self.client.delete_collection(name=self.settings.rag_collection_name)
            except Exception:
                log.debug("rag collection did not exist during rebuild", exc_info=True)
        return self.client.get_or_create_collection(
            name=self.settings.rag_collection_name,
            metadata={"hnsw:space": "cosine"},
        )

    def _delete_source_chunks(self, collection: Any) -> None:
        try:
            collection.delete(where={"source_url": self.settings.rag_source_url})
        except Exception:
            log.debug("rag source delete skipped", exc_info=True)

    def _is_document_indexed(self, collection: Any, *, document_hash: str) -> bool:
        try:
            result = collection.get(where={"document_hash": document_hash}, include=[])
        except Exception:
            return False
        return bool(result.get("ids"))

    def _write_progress(self, payload: dict[str, Any]) -> None:
        self.progress_file.write_text(json.dumps(payload, indent=2, ensure_ascii=True), encoding="utf-8")


class DBIRRetriever:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.persist_dir = Path(self.settings.rag_persist_dir).resolve()
        self.persist_dir.mkdir(parents=True, exist_ok=True)
        self.client = chromadb.PersistentClient(path=str(self.persist_dir))
        self.embedder = TitanEmbedder(self.settings)

    def _empty_report(self, query: str) -> RagQualityReport:
        return RagQualityReport(
            query=query,
            retrieved_raw=0,
            retrieved_passed=0,
            quality_level="low",
            rerank_enabled=bool(self.settings.rag_rerank_enabled),
        )

    def _fetch_contexts(self, clean_query: str, n_results: int) -> list[RetrievedContext]:
        try:
            collection = self.client.get_collection(name=self.settings.rag_collection_name)
        except Exception:
            return []
        embedding, _ = self.embedder.embed_text(clean_query)
        results = collection.query(
            query_embeddings=[embedding],
            n_results=max(1, n_results),
            include=["documents", "metadatas", "distances"],
        )
        documents = results.get("documents", [[]])[0]
        metadatas = results.get("metadatas", [[]])[0]
        distances = results.get("distances", [[]])[0]
        contexts: list[RetrievedContext] = []
        for document, metadata, distance in zip(documents, metadatas, distances):
            if not document or not isinstance(metadata, dict):
                continue
            contexts.append(
                RetrievedContext(
                    source=str(metadata.get("source") or DBIR_SOURCE_NAME),
                    title=str(metadata.get("section_title") or DBIR_SOURCE_NAME),
                    excerpt=_trim_excerpt(str(document)),
                    page_start=int(metadata.get("page_start")) if metadata.get("page_start") is not None else None,
                    page_end=int(metadata.get("page_end")) if metadata.get("page_end") is not None else None,
                    section_title=str(metadata.get("section_title")) if metadata.get("section_title") else None,
                    relevance_score=round(1 / (1 + float(distance or 0.0)), 4),
                )
            )
        return contexts

    def search(self, query: str, top_k: int = 6) -> tuple[list[RetrievedContext], RagQualityReport]:
        clean_query = re.sub(r"\s+", " ", query).strip()
        if not clean_query:
            return [], self._empty_report("")

        tk = max(1, top_k)
        fetch_k = min(max(tk * 3, tk), 24)
        contexts = self._fetch_contexts(clean_query, fetch_k)
        if not contexts:
            return [], RagQualityReport(
                query=clean_query,
                retrieved_raw=0,
                retrieved_passed=0,
                quality_level="low",
                rerank_enabled=bool(self.settings.rag_rerank_enabled),
            )

        rerank_on = bool(self.settings.rag_rerank_enabled)
        rerank_applied = False
        ordered: list[RetrievedContext]

        if rerank_on:
            reranker = CrossEncoderReranker(self.settings.rag_rerank_model)
            ordered = reranker.rerank(clean_query, contexts)
            rerank_applied = any(c.rerank_score is not None for c in ordered)
        else:
            ordered = sorted(contexts, key=lambda c: c.relevance_score, reverse=True)

        min_score = float(self.settings.rag_rerank_min_score)
        final: list[RetrievedContext]
        if rerank_applied:
            filtered = [c for c in ordered if c.rerank_score is not None and c.rerank_score >= min_score]
            final = filtered[:tk]
            if not final:
                final = ordered[:tk]
        else:
            final = ordered[:tk]

        report = build_rag_quality_report(
            query=clean_query,
            ordered=ordered,
            final=final,
            rerank_enabled=rerank_on,
            rerank_model=self.settings.rag_rerank_model,
            rerank_applied=rerank_applied,
        )
        return final, report

    def is_ready(self) -> bool:
        try:
            collection = self.client.get_collection(name=self.settings.rag_collection_name)
        except Exception:
            return False
        return collection.count() > 0


def build_dbir_query(
    *,
    initial_state: InitialAgentState,
    raw_text: str,
    max_chars: int,
) -> str:
    parts: list[str] = []
    if initial_state.filename:
        parts.append(f"filename: {initial_state.filename}")
    if initial_state.input_type:
        parts.append(f"input_type: {initial_state.input_type}")
    if initial_state.risk_level_base:
        parts.append(f"risk_level: {initial_state.risk_level_base}")
    if initial_state.baseline_findings:
        top_findings = initial_state.baseline_findings[:4]
        finding_bits = []
        for finding in top_findings:
            finding_bits.append(
                " | ".join(
                    part
                    for part in [
                        finding.title.strip(),
                        finding.description.strip(),
                        " ".join(finding.related_patterns[:3]).strip(),
                    ]
                    if part
                )
            )
        parts.append("findings: " + " || ".join(bit for bit in finding_bits if bit))
    if raw_text.strip():
        compact_text = re.sub(r"\s+", " ", raw_text).strip()
        parts.append("raw_context: " + compact_text[: max(0, max_chars // 2)])
    query = "\n".join(part for part in parts if part).strip()
    return query[:max_chars]
