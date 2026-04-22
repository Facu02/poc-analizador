from __future__ import annotations

import html
import re


BASE_STYLE = """
:root {
  color-scheme: light;
  --bg: #f4f1ea;
  --paper: #fffdf8;
  --ink: #1f2933;
  --muted: #52606d;
  --line: #d9d2c3;
  --accent: #9f3a22;
  --accent-soft: rgba(159, 58, 34, 0.08);
  --high: #b42318;
  --medium: #b54708;
  --low: #027a48;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: Georgia, "Times New Roman", serif;
  background:
    radial-gradient(circle at top right, rgba(159, 58, 34, 0.09), transparent 30%),
    linear-gradient(180deg, #efe8da 0%, var(--bg) 35%, #ece8de 100%);
  color: var(--ink);
}
.report-shell {
  max-width: 1080px;
  margin: 0 auto;
  padding: 32px 20px 56px;
}
.report-card {
  background: var(--paper);
  border: 1px solid rgba(31, 41, 51, 0.08);
  box-shadow: 0 24px 70px rgba(31, 41, 51, 0.1);
}
.report-header {
  padding: 32px 36px 22px;
  border-bottom: 1px solid var(--line);
  background: linear-gradient(135deg, rgba(159, 58, 34, 0.08), rgba(255, 253, 248, 0.4));
}
.report-body {
  padding: 28px 36px 40px;
}
h1, h2, h3, h4 {
  font-family: "Palatino Linotype", Georgia, serif;
  line-height: 1.2;
  margin: 0 0 14px;
}
h1 { font-size: 2.2rem; }
h2 {
  font-size: 1.35rem;
  margin-top: 32px;
  padding-top: 12px;
  border-top: 1px solid var(--line);
}
h3 { font-size: 1.08rem; margin-top: 22px; }
p, li { color: var(--ink); line-height: 1.65; }
ul, ol { padding-left: 1.4rem; }
table {
  width: 100%;
  border-collapse: collapse;
  margin: 16px 0;
  font-size: 0.95rem;
}
th, td {
  border: 1px solid var(--line);
  padding: 10px 12px;
  vertical-align: top;
}
th {
  text-align: left;
  background: rgba(31, 41, 51, 0.04);
}
.lede { color: var(--muted); font-size: 1rem; max-width: 70ch; }
.badge {
  display: inline-block;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 0.78rem;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  border: 1px solid currentColor;
}
.severity-high { color: var(--high); background: rgba(180, 35, 24, 0.08); }
.severity-medium { color: var(--medium); background: rgba(181, 71, 8, 0.08); }
.severity-low { color: var(--low); background: rgba(2, 122, 72, 0.08); }
.finding-card {
  border: 1px solid var(--line);
  background: linear-gradient(180deg, #fffdfa, #fffaf3);
  padding: 18px 18px 8px;
  margin: 16px 0;
}
.evidence-ref {
  display: inline-block;
  margin: 4px 8px 4px 0;
  padding: 6px 10px;
  border-radius: 8px;
  color: var(--accent);
  background: var(--accent-soft);
  text-decoration: none;
  font-size: 0.88rem;
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 12px;
  margin-top: 18px;
}
.meta-card {
  border: 1px solid var(--line);
  padding: 12px 14px;
  background: rgba(31, 41, 51, 0.02);
}
code {
  font-family: "Consolas", "Courier New", monospace;
  background: rgba(31, 41, 51, 0.06);
  padding: 0.1rem 0.3rem;
  border-radius: 4px;
}
blockquote {
  margin: 14px 0;
  padding: 10px 14px;
  border-left: 3px solid var(--accent);
  background: rgba(159, 58, 34, 0.05);
}
.artifact-link, a.evidence-ref {
  color: var(--accent);
  text-decoration: underline;
  text-underline-offset: 2px;
  word-break: break-all;
}
.artifact-ref-list { margin: 12px 0 0; }
.artifact-uri { display: block; font-size: 0.82rem; color: var(--muted); margin-top: 4px; word-break: break-all; }
@media (max-width: 720px) {
  .report-shell { padding: 16px 10px 28px; }
  .report-header, .report-body { padding-left: 18px; padding-right: 18px; }
  h1 { font-size: 1.7rem; }
}
"""


def render_report_document(title: str, body_html: str, *, document_api_base: str | None = None) -> str:
    cleaned_title = html.escape((title or "Informe de Priorizacion de Detecciones de Seguridad").strip())
    content = (body_html or "").strip()
    if not content:
        content = "<section><h2>Informe no disponible</h2><p>No se genero contenido para el informe.</p></section>"
    if "<html" in content.lower():
        return content
    if not re.search(r"<(?:section|article|div|h1|h2|p|table|ul|ol)\b", content, flags=re.IGNORECASE):
        escaped = html.escape(content)
        content = f"<section><p>{escaped}</p></section>"
    base_href = ""
    if document_api_base and document_api_base.strip():
        normalized = document_api_base.strip().rstrip("/") + "/"
        base_href = f'    <base href="{html.escape(normalized)}" />\n'
    return f"""<!DOCTYPE html>
<html lang="es">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
{base_href}    <title>{cleaned_title}</title>
    <style>{BASE_STYLE}</style>
  </head>
  <body>
    <main class="report-shell">
      <article class="report-card">
        <header class="report-header">
          <h1>{cleaned_title}</h1>
          <p class="lede">Informe detallado de priorizacion de seguridad generado a partir de hallazgos clasificados.</p>
        </header>
        <div class="report-body">
          {content}
        </div>
      </article>
    </main>
  </body>
</html>"""
