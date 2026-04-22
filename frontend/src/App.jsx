import { useState } from "react";
import { MarkdownAnswer } from "./MarkdownAnswer.jsx";

const API_URL = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

const initialResponse = null;

function ragBadgeClass(level) {
  if (level === "high") return "rag-badge rag-badge-high";
  if (level === "low") return "rag-badge rag-badge-low";
  return "rag-badge rag-badge-medium";
}

const GENERIC_RAG_TITLES = new Set(["", "DBIR 2025", "Verizon DBIR 2025"]);

function formatRagSectionLabel(ch) {
  const title = (ch.title || "").trim();
  if (!GENERIC_RAG_TITLES.has(title)) return title;
  const a = ch.page_start;
  const b = ch.page_end;
  if (a != null && b != null && b !== a) return `DBIR 2025 · págs. ${a}–${b}`;
  if (a != null) return `DBIR 2025 · pág. ${a}`;
  return "DBIR 2025 · ubicación de página no indexada";
}

function classifierPipelineHasNothingToShow(pipeline) {
  if (!pipeline?.classifier_output) return true;
  const co = pipeline.classifier_output;
  const counts =
    (co.classified_findings?.length ?? 0) +
    (co.merged_or_dropped_findings?.length ?? 0) +
    (co.top_recommended_detector_ids?.length ?? 0) +
    (co.classification_uncertainties?.length ?? 0);
  if (counts > 0) return false;
  const raw = (pipeline.classifier_answer?.raw_text || "").trim();
  if (!raw) return true;
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const n =
        (parsed.classified_findings?.length ?? 0) +
        (parsed.merged_or_dropped_findings?.length ?? 0) +
        (parsed.top_recommended_detector_ids?.length ?? 0) +
        (parsed.classification_uncertainties?.length ?? 0);
      return n === 0;
    }
  } catch {
    return false;
  }
  return false;
}

export default function App() {
  const [text, setText] = useState("");
  const [file, setFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [response, setResponse] = useState(initialResponse);
  const [error, setError] = useState("");
  const [ragOpen, setRagOpen] = useState(true);

  async function handleAnalyze() {
    setLoading(true);
    setError("");
    const formData = new FormData();
    formData.append("text", text);
    if (file) {
      formData.append("file", file);
    }

    try {
      const result = await fetch(`${API_URL}/analyze/pipeline/reporting`, {
        method: "POST",
        body: formData
      });
      if (!result.ok) {
        throw new Error(`Request failed with status ${result.status}`);
      }
      const payload = await result.json();
      setResponse(payload);
    } catch (err) {
      setError(err.message || "Unexpected error");
    } finally {
      setLoading(false);
    }
  }

  const pipeline = response?.classifier_output != null ? response : null;
  const ragReports = pipeline?.analyzer_debug?.rag_quality_reports ?? [];
  const reportHtml = pipeline?.reporting_output?.report_body || "";
  const reportTitle = pipeline?.reporting_output?.report_title || "informe-seguridad";

  function openReportInNewTab() {
    if (!reportHtml) {
      return;
    }
    const blob = new Blob([reportHtml], { type: "text/html;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    window.open(url, "_blank", "noopener,noreferrer");
    window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }

  function downloadReport() {
    if (!reportHtml) {
      return;
    }
    const blob = new Blob([reportHtml], { type: "text/html;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    const safeTitle = reportTitle.toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "") || "informe-seguridad";
    anchor.href = url;
    anchor.download = `${safeTitle}.html`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }

  return (
    <main className="page-shell">
      <section className="card hero-card">
        <div>
          <p className="eyebrow">DataSec POC</p>
          <h1>Analisis minimo con FastAPI y Strands Agents</h1>
          <p className="subcopy">
            Sube un archivo o pega texto para ejecutar el pipeline Analyzer → Classifier (MITRE MCP). Trazas y spans en Langfuse.
          </p>
        </div>
      </section>

      <section className="grid">
        <div className="card">
          <label className="label" htmlFor="context">
            Texto o contexto
          </label>
          <textarea
            id="context"
            className="text-input"
            rows="12"
            value={text}
            onChange={(event) => setText(event.target.value)}
            placeholder="Pega aqui texto libre, logs o contexto de analisis"
          />

          <label className="label" htmlFor="file">
            Archivo opcional
          </label>
          <input
            id="file"
            className="file-input"
            type="file"
            onChange={(event) => setFile(event.target.files?.[0] || null)}
          />

          <button className="analyze-button" onClick={handleAnalyze} disabled={loading}>
            {loading ? "Analizando..." : "Ejecutar pipeline"}
          </button>

          {error ? <p className="error-box">{error}</p> : null}
        </div>

        <div className="stack">
          {pipeline && !classifierPipelineHasNothingToShow(pipeline) ? (
            <section className="card">
              <div className="panel-header">
                <h2>Respuesta (Pipeline)</h2>
                <span>
                  {pipeline.input_type || response?.input_type || "sin datos"}
                  {pipeline.mitre_connection ? ` · MCP: ${pipeline.mitre_connection}` : ""}
                </span>
              </div>
              <div className="usage-strip">
                <span>
                  Hallazgos clasificados: {pipeline.classifier_output?.classified_findings?.length ?? 0}
                </span>
                <span>
                  Detectores top: {pipeline.classifier_output?.top_recommended_detector_ids?.length ?? 0}
                </span>
                <span>
                  Fuente MITRE (servidor): <strong>{pipeline.mitre_connection}</strong>
                </span>
                <span>
                  Fuente MITRE (output): {pipeline.classifier_output?.mitre_source ?? "—"}
                </span>
              </div>
              <div className="response-panel markdown-body">
                <MarkdownAnswer
                  key={pipeline.session_id ?? response?.session_id ?? "idle"}
                  source={pipeline.classifier_answer?.raw_text}
                  emptyFallback="La respuesta del clasificador aparecera aqui."
                />
              </div>
              <div className="usage-strip">
                <span>
                  Tokens (Strands): analyzer {pipeline.analyzer_usage?.total_tokens ?? "—"} · classifier{" "}
                  {pipeline.classifier_usage?.total_tokens ?? "—"}
                  {pipeline.reporting_usage != null
                    ? ` · reporting ${pipeline.reporting_usage?.total_tokens ?? "—"}`
                    : ""}
                </span>
                <span>
                  Llamadas a tools (analyzer): {pipeline.analyzer_usage?.tool_calls_count ?? 0}
                </span>
              </div>
            </section>
          ) : null}

          {ragReports.length > 0 ? (
            <section className="card rag-card">
              <button type="button" className="rag-toggle" onClick={() => setRagOpen((o) => !o)}>
                <span className="panel-header rag-toggle-inner">
                  <h2>Contexto DBIR</h2>
                  <span>{ragOpen ? "Ocultar" : "Mostrar"}</span>
                </span>
              </button>
              {ragOpen ? (
                <div className="rag-body">
                  <div className="rag-intro">
                    <p>
                      <strong>Origen de los números:</strong> la consulta en inglés se convierte en un vector y el índice
                      recupera fragmentos del DBIR por <strong>similitud coseno</strong> entre ese vector y el de cada
                      trozo (0 = poco parecido, 1 = máximo parecido en ese espacio de embeddings). Sobre esos candidatos,
                      un modelo <strong>cross-encoder</strong> puntúa cada par (consulta + extracto) con un{" "}
                      <strong>logit</strong>; con eso se reordena la lista y solo los primeros <em>top_k</em> se envían al
                      agente.
                    </p>
                    <p>
                      <strong>Cosine</strong> en la tabla es esa similitud por fragmento.                       <strong>Re-rank (rel.)</strong>{" "}
                      es el logit llevado a 0–1 <em>solo entre los fragmentos de esa misma búsqueda</em> (min–max en el
                      backend): <strong>1,000 = el mejor del lote</strong>, no un porcentaje de certeza global. El
                      promedio de logit y el rango (máx − mín) arriba describen ese mismo lote. Pasá el mouse en la celda
                      de re-rank para ver el logit bruto.
                    </p>
                  </div>
                  {ragReports.map((rep, ri) => {
                    const qualityLabels = { high: "alta", medium: "media", low: "baja" };
                    const qlabel = qualityLabels[rep.quality_level] ?? rep.quality_level;
                    return (
                      <div key={`rag-${ri}-${rep.query?.slice(0, 24) ?? ri}`} className="rag-report-block">
                        <div className="rag-report-head">
                          <span className={ragBadgeClass(rep.quality_level)}>calidad: {qlabel}</span>
                          <span className="rag-meta">
                            {rep.retrieved_raw} fragmentos del índice vectorial → {rep.retrieved_passed} al modelo
                            {rep.rerank_enabled
                              ? rep.rerank_model
                                ? ` · re-rank activo (${rep.rerank_model})`
                                : " · re-rank sin modelo"
                              : " · re-rank desactivado"}
                          </span>
                        </div>
                        <p className="rag-query">
                          <strong>Query usada:</strong> {rep.query}
                        </p>
                        <div className="rag-scores">
                          <span>
                            Cosine promedio (lote): <strong>{rep.avg_cosine_score?.toFixed?.(3) ?? "—"}</strong>
                          </span>
                          {rep.avg_rerank_score != null ? (
                            <span>
                              Logit re-rank promedio: <strong>{rep.avg_rerank_score?.toFixed?.(3) ?? "—"}</strong>
                              {rep.rerank_logit_spread != null ? (
                                <>
                                  {" "}
                                  · dispersión (máx − mín):{" "}
                                  <strong>{rep.rerank_logit_spread?.toFixed?.(3) ?? "—"}</strong>
                                </>
                              ) : null}
                            </span>
                          ) : null}
                        </div>
                        <div className="table-wrap">
                          <table className="rag-table">
                            <thead>
                              <tr>
                                <th>Orden</th>
                                <th>Al modelo</th>
                                <th>Sección / página</th>
                                <th title="Similitud coseno entre embedding de la consulta y el del fragmento (índice vectorial; 0–1)">
                                  Cosine ↑
                                </th>
                                <th title="Logit del cross-encoder normalizado a 0–1 solo entre los fragmentos de esta búsqueda; la celda muestra el valor y el tooltip el logit bruto">
                                  Re-rank (rel.) ↑
                                </th>
                              </tr>
                            </thead>
                            <tbody>
                              {(rep.chunks ?? []).map((ch) => {
                                const displayTitle = formatRagSectionLabel(ch);
                                const isGeneric = GENERIC_RAG_TITLES.has((ch.title || "").trim());
                                const sec = (ch.section || "").trim();
                                const showSection =
                                  sec &&
                                  sec !== (ch.title || "").trim() &&
                                  !GENERIC_RAG_TITLES.has(sec);
                                return (
                                  <tr
                                    key={`${ri}-${ch.final_rank}-${ch.title}-${ch.page_start}-${ch.cosine_score}`}
                                    className={ch.passed ? "rag-row-pass" : "rag-row-drop"}
                                  >
                                    <td>{ch.final_rank}</td>
                                    <td className={ch.passed ? "rag-passed-yes" : "rag-passed-no"}>
                                      {ch.passed ? "✓ sí" : "✗ no"}
                                    </td>
                                    <td>
                                      <div className={`rag-title${isGeneric ? " rag-title-generic" : ""}`}>
                                        {displayTitle}
                                      </div>
                                      {showSection ? <div className="rag-section">{sec}</div> : null}
                                    </td>
                                    <td>{ch.cosine_score?.toFixed?.(3) ?? ch.cosine_score}</td>
                                    <td
                                      title={
                                        ch.rerank_score != null
                                          ? `Logit crudo: ${Number(ch.rerank_score).toFixed(4)}`
                                          : ""
                                      }
                                      className={
                                        ch.rerank_relative == null
                                          ? ""
                                          : ch.rerank_relative >= 0.66
                                            ? "rag-score-high"
                                            : ch.rerank_relative >= 0.33
                                              ? "rag-score-medium"
                                              : "rag-score-low"
                                      }
                                    >
                                      {ch.rerank_relative != null
                                        ? ch.rerank_relative?.toFixed?.(3)
                                        : ch.rerank_score != null
                                          ? ch.rerank_score?.toFixed?.(3)
                                          : "—"}
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : null}
            </section>
          ) : null}

          {pipeline?.reporting_output ? (
            <section className="card">
              <div className="panel-header">
                <h2>Informe final (HTML)</h2>
                <span>{pipeline.reporting_output.report_format}</span>
              </div>
              <div className="report-actions">
                <button className="secondary-button" onClick={openReportInNewTab}>
                  Abrir en pestaña nueva
                </button>
                <button className="secondary-button" onClick={downloadReport}>
                  Guardar HTML
                </button>
              </div>
              <div className="usage-strip">
                <span>
                  Hallazgos priorizados: {pipeline.reporting_output.report_metadata?.priority_findings_count ?? 0}
                </span>
                <span>
                  Acciones sugeridas: {pipeline.reporting_output.report_metadata?.recommended_actions_count ?? 0}
                </span>
              </div>
              <iframe
                title={pipeline.reporting_output.report_title || "Informe de seguridad"}
                srcDoc={reportHtml}
                className="report-frame"
              />
            </section>
          ) : null}
        </div>
      </section>
    </main>
  );
}
