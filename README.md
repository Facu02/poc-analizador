# DataSec POC

POC fullstack para analisis de seguridad con arquitectura secuencial de 3 pasos:

1. `Analyzer Agent`
2. `Classifier Agent`
3. `Reporting Agent`

El sistema recibe texto o archivos, detecta el tipo de input, hace parsing y profiling programatico en Python, genera hallazgos base, clasifica con MITRE ATT&CK y produce un informe HTML final orientado a consumo humano.

## Stack

- Backend: `FastAPI`, `pandas`, `Strands Agents`, `AWS Bedrock`
- Frontend: `React` + `Vite`
- Observabilidad: session logs JSON + `Langfuse` opcional

## Estructura

```text
datasec-poc/
  backend/
  frontend/
  logs/
  .env.example
  docker-compose.yml
```

## Requisitos

- Python `3.13+`
- Node.js `20+`
- npm
- Credenciales AWS con acceso a Bedrock
- Opcional: `pipx` para instalar `mitre-attack-mcp`

## Configuracion de entorno

Copiar `.env.example` a `backend/.env`:

```powershell
cd "C:\Users\facun\Desktop\DataSec challenge\datasec-poc\backend"
Copy-Item ..\.env.example .env
```

Variables disponibles:

### AWS y modelos

- `AWS_REGION`: region de Bedrock.
- `AWS_PROFILE`: perfil AWS CLI opcional.
- `AWS_ACCESS_KEY_ID`: access key si no usas perfil.
- `AWS_SECRET_ACCESS_KEY`: secret key si no usas perfil.
- `AWS_SESSION_TOKEN`: opcional si usas credenciales temporales.
- `BEDROCK_MODEL_ID`: modelo principal para `Analyzer` y `Classifier`.
- `REPORTING_MODEL_ID`: modelo del paso 3. Si queda vacio, usa `BEDROCK_MODEL_ID`.

### Backend

- `BACKEND_HOST`: host de FastAPI.
- `BACKEND_PORT`: puerto de FastAPI.
- `FRONTEND_ORIGIN`: origen permitido por CORS. Puede ser una lista separada por comas.

### Logs y artifacts

- `LOG_DIR`: carpeta de logs de sesion.
- `ESTIMATED_CHARS_PER_TOKEN`: heuristica local para estimar tokens en las respuestas de uso (aprox.).
- `MAX_OUTPUT_TOKENS_ESTIMATE`: tope de referencia para estimaciones de salida (no bloquea llamadas).

### MITRE MCP opcional

- `MITRE_MCP_COMMAND`: binario/comando para levantar el MCP.
- `MITRE_MCP_DATA_DIR`: carpeta de datos del MCP.

Instalacion sugerida:

```powershell
pipx install git+https://github.com/stoyky/mitre-attack-mcp
```

## Ejemplo minimo de `.env`

```env
AWS_REGION=us-west-2
AWS_ACCESS_KEY_ID=tu_access_key
AWS_SECRET_ACCESS_KEY=tu_secret_key
BEDROCK_MODEL_ID=anthropic.claude-3-5-haiku-20241022-v1:0
REPORTING_MODEL_ID=
FRONTEND_ORIGIN=http://localhost:5173
LOG_DIR=../logs/sessions
```

## Ejecutar en local

### Backend

```powershell
cd "C:\Users\facun\Desktop\DataSec challenge\datasec-poc\backend"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Backend disponible en:

- `http://127.0.0.1:8000`
- healthcheck: `http://127.0.0.1:8000/health`

### Frontend

```powershell
cd "C:\Users\facun\Desktop\DataSec challenge\datasec-poc\frontend"
npm install
npm run dev
```

Frontend disponible en:

- `http://localhost:5173`

## Ejecutar con Docker Compose

```powershell
cd "C:\Users\facun\Desktop\DataSec challenge\datasec-poc"
docker compose up --build
```

Servicios:

- frontend: `http://localhost:5173`
- backend: `http://127.0.0.1:8000`

## Flujo real de la aplicacion

### 1. Entrada

El usuario manda:

- texto libre, o
- un archivo `csv`, `json`, `jsonl`, `log`, `txt`

La UI principal hoy usa:

- `POST /analyze/pipeline/reporting`

### 2. Deteccion de tipo de input

`InputParser`:

- detecta si el input es `csv`, `json`, `jsonl`, `log`, `text` o `unknown`
- si puede, lo transforma a `DataFrame`
- si es log, intenta parsear timestamps, levels, IPs y metadata de calidad de parseo

Importante:

- Python si lee el input completo
- el LLM no recibe el archivo crudo completo por defecto

### 3. Profiling y heuristicas programaticas

Antes del LLM, el backend hace trabajo programatico:

- `DataProfiler`: filas, columnas, dtypes, missing values, cardinalidad, columnas numericas, datetime candidata, parse notes
- `SecurityAnalyzer`: heuristicas de riesgo, scanning, bursts, IPs frecuentes, path traversal, probing, outliers, columnas sensibles, etc.
- `EvidenceSelector`: construye un estado compacto y lo recorta para no mandar demasiado contexto al modelo

### 4. Paso 1: Analyzer Agent

El `Analyzer Agent` no recibe el archivo entero.

Recibe un contexto compacto con:

- caracterizacion del dataset
- baseline findings ya calculados
- tools disponibles

Puede llamar tools acotadas para pedir evidencia puntual del dataset o contexto del DBIR. El agente elige cuales invocar; no se ejecutan todas automaticamente.

Salida: `AnalyzerOutput`

### 5. Paso 2: Classifier Agent

Toma el `AnalyzerOutput` compacto y:

- deduplica findings
- prioriza
- mapea a MITRE ATT&CK via MCP
- selecciona detectores recomendados
- preserva/incorpora incertidumbres

No relee logs crudos ni rehace parsing.

Salida: `ClassifierOutput`

### 6. Paso 3: Reporting Agent

Toma principalmente:

- `ClassifierOutput`
- `ReportingContext` derivado del analisis (detectores, next steps, fragmentos DBIR acumulados)

Genera:

- un informe HTML detallado en español
- metadata del reporte

No relee dataset ni recalcula MITRE. No tiene tools.

### 7. Frontend

La UI muestra:

- texto raw del clasificador
- informe HTML final embebido
- opciones para abrir el HTML en otra pestaña o guardarlo como archivo `.html`

## Diagrama de flujo

```mermaid
flowchart TD
    A["Usuario: texto o archivo"] --> B["Frontend"]
    B --> C["POST /analyze/pipeline/reporting"]
    C --> D["InputParser"]
    D --> E["DataProfiler"]
    E --> F["SecurityAnalyzer + EvidenceSelector"]
    F --> G["AnalyzerAgentInput"]
    G --> H["Analyzer Agent (Strands/Bedrock)"]
    H --> I["AnalyzerOutput + dbir_results"]
    I --> J["ClassifierAgentInput"]
    J --> K["Classifier Agent + MITRE MCP"]
    K --> L["ClassifierOutput"]
    L --> M["ReportingAgentInput (con ReportingContext + dbir_results)"]
    M --> N["Reporting Agent (Strands/Bedrock)"]
    N --> O["ReportingOutput: HTML final"]
    O --> P["Frontend: visor HTML"]
```

## Arquitectura de agentes

### Como funciona cada agente

Cada agente esta definido por un JSON en `app/agents/config/` y sigue el mismo ciclo:

```
JSON config → agent_factory → registry (resolucion de tools/hooks/modelo) → strands_runner → Strands Agent → structured_output
```

- `config_loader.py`: lee el JSON y el system prompt `.md` del disco.
- `registry.py`: convierte los strings del JSON (`"analyzer_tools_auto"`, `"mitre_tools_dynamic"`) en objetos Python concretos.
- `agent_factory.py`: orquesta los pasos anteriores y llama a `run_structured_strands_agent`.
- `strands_runner.py`: instancia `BedrockModel` + `Agent` de Strands, ejecuta el prompt y valida la salida contra el modelo Pydantic.

### Tools por agente

| Agente | Token en config | Tools reales |
|--------|-----------------|-------------|
| Analyzer (datos) | `analyzer_tools_auto` | `search_dbir` + 7 tools de dataset |
| Analyzer (texto) | `analyzer_tools_auto` | solo `search_dbir` |
| Classifier | `mitre_tools_dynamic` | MCPClient con tools del servidor MITRE |
| Reporting | `[]` | ninguna |

Las tools se **registran** como catalogo disponible; el LLM elige cuales invocar en cada corrida.

### Tools del Analyzer explicadas

| Tool | Fuente | Para que sirve |
|------|--------|----------------|
| `search_dbir` | Indice vectorial Chroma (RAG) | Contexto externo del Verizon DBIR 2025. Query en ingles. Resultados van al LLM y se acumulan en `dbir_results` para el paso 3. |
| `get_parse_quality` | `ProfileSummary` en memoria | Calidad de parseo de logs (formato, % lineas, notas). Solo aplica a `input_type == "log"`. |
| `get_dataset_summary` | `ProfileSummary` en memoria | Filas, columnas, missing, cardinalidad, stats numericos, muestra de filas. |
| `get_risk_breakdown` | `RiskAssessment` en memoria | Score de riesgo ya calculado y sus drivers. |
| `get_top_client_ips` | `DataFrame` en memoria | IPs mas frecuentes si existe columna de IP. |
| `get_pattern_counts` | `DataFrame` en memoria | Conteos de patrones (exploit, path_traversal, cgi_probing, etc.) y distribucion de niveles de log. |
| `get_examples_for_pattern` | `DataFrame` en memoria | Pocas lineas sanitizadas de ejemplo para un patron especifico. |
| `get_burst_activity` | `DataFrame` en memoria | Posibles rafagas por IP/minuto con threshold configurable. |

Ninguna de estas tools lee disco ni llama servicios externos (excepto `search_dbir`).

---

## Entrada y salida detallada de cada agente

### Agente 1 — Analyzer

**Input al LLM (construido por `StructuredAnalyzerAgentService._build_user_prompt`):**

En modo datos (`csv/json/jsonl/log`): JSON del `AnalyzerAgentInput` embebido en el prompt.
En modo texto (`text`): prompt estructurado con la descripcion del ecosistema + `DatasetCharacterization` fija.

**`AnalyzerAgentInput` (modelo logico, no enviado directo):**

| Campo | Tipo | Para que sirve |
|-------|------|----------------|
| `session_id` | `str` | Id de la sesion para trazas y logs. |
| `dataset` | `DatasetCharacterization` | Resumen del dataset que el modelo debe reflejar en su salida. |
| `ecosystem_description` | `str \| None` | Texto libre del ecosistema (solo modo texto). |
| `baseline_findings` | `list[SecurityFinding]` | Hallazgos high/medium ya calculados en Python. Hasta 8. |
| `available_tools` | `list[AvailableToolDescriptor]` | Nombres y descripciones de tools disponibles (texto en el prompt). |

**`DatasetCharacterization`:**

| Campo | Para que sirve |
|-------|----------------|
| `input_type` | Tipo detectado: `csv`, `json`, `jsonl`, `log`, `text`, `unknown`. |
| `filename` | Nombre del archivo subido si aplica. |
| `row_count`, `column_count` | Dimensiones del dataset. |
| `columns` | Nombres de columnas (hasta 12). |
| `log_format` | Formato de log detectado si aplica (ej. `nginx`, `apache`). |
| `datetime_column_candidate` | Columna temporal detectada. |
| `time_range` | `start`/`end` ISO del rango temporal si existe columna datetime. |
| `parse_quality` | `success_rate` (fraccion de lineas parseadas) y `notes`. |
| `risk_score_base` | Score numerico calculado por `compute_risk_assessment`. |
| `risk_level_base` | Nivel: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. |

**`SecurityFinding` (baseline):**

| Campo | Para que sirve |
|-------|----------------|
| `code` | Codigo unico del hallazgo (ej. `BRUTE_FORCE`). |
| `type` | Categoria del hallazgo. |
| `severity` | `high`, `medium`, `low`. |
| `title` | Titulo corto. |
| `detail` | Descripcion tecnica detallada. |
| `description` | Descripcion orientada a humanos. |
| `field` | Columna del dataset relacionada si aplica. |
| `evidence` | Dict con metricas de evidencia (conteos, ips, etc.). |
| `count` | Cantidad de eventos relacionados. |
| `related_ips` | IPs involucradas. |
| `related_patterns` | Patrones detectados relacionados. |

**Salida del LLM — `AnalyzerOutput`:**

| Campo | Para que sirve |
|-------|----------------|
| `dataset_characterization` | El modelo debe reflejar el dataset recibido. El backend lo pisa en modo texto. |
| `observed_patterns` | Patrones detectados por el modelo. Cada `ObservedPattern`: `code`, `title`, `severity`, `evidence_strength` (high/medium/low), `rationale`, `supporting_metrics`. |
| `prioritized_findings` | Hallazgos priorizados por el modelo. Cada `PrioritizedFinding`: `id` (F-001...), `title`, `severity`, `priority_rank`, `summary`, `candidate_detector_ids`. |
| `candidate_detectors` | Detectores propuestos. Cada `CandidateDetector`: `id` (DET-001...), `name`, `severity`, `logic_summary`, `suggested_threshold`, `data_requirements`. |
| `investigation_next_steps` | `InvestigationNextStep`: `title`, `reason`, `priority`. |
| `uncertainties` | `UncertaintyItem`: `topic`, `description`, `impact`, `mitigation`. |
| `tool_calls_log` | El backend fusiona el runtime aqui. `ToolCallLogEntry`: `tool_name`, `used`, `purpose`, `status`. |

**Respuesta HTTP — `AnalyzerAgentResponse`:**

| Campo | Para que sirve |
|-------|----------------|
| `session_id`, `input_type`, `filename` | Metadatos de la corrida. |
| `analyzer_output` | `AnalyzerOutput` final con `tool_calls_log` mergeado. |
| `answer` | `AnalyzerAgentResult`: `provider`, `raw_text` (respuesta cruda del modelo), `structured_output`. |
| `usage` | `UsageCost`: `model_id`, `input_tokens`, `output_tokens`, `total_tokens`, cache tokens, `note`, `tool_calls_count`, `tool_output_chars`. |
| `tool_calls_log` | `list[ToolCallRecord]` del runtime: `tool`, `args`, `purpose`, `result_summary`, `result_chars`, `cached`, `blocked`. |
| `debug` | `DebugTrace`: `steps` (trace interno), `session_log_path`, `parse_success_rate`, `agent_tools_catalog`, `rag_quality_reports`. |
| `dbir_results` | Fragmentos DBIR acumulados en memoria durante `search_dbir`. Se propagan al paso 3. `RetrievedContext`: `source`, `title`, `excerpt`, `page_start`, `page_end`, `section_title`, `relevance_score`, `rerank_score`. |

---

### Agente 2 — Classifier

**Input al LLM:** texto con `mitre_connection=mcp` + reglas + JSON del `ClassifierAgentInput`.

**`ClassifierAgentInput`:**

| Campo | Para que sirve |
|-------|----------------|
| `session_id` | Id de sesion. |
| `dataset_summary` | Dict resumido: `input_type`, `filename`, `risk_level_base`, `risk_score_base`, `row_count`, `column_count`. |
| `prioritized_findings` | Lista de `PrioritizedFinding` del paso 1. |
| `candidate_detectors` | Lista de `CandidateDetector` del paso 1. |
| `uncertainties` | Lista de `UncertaintyItem` del paso 1. |

**Tools:** `mitre_tools_dynamic` → `MCPClient` conectado al servidor `mitre-attack-mcp`. El modelo usa sus operaciones para buscar tecnicas y tacticas MITRE. Si el servidor no esta disponible, el pipeline devuelve 503.

**Salida del LLM — `ClassifierOutput`:**

| Campo | Para que sirve |
|-------|----------------|
| `classified_findings` | Hallazgos clasificados. `ClassifiedFinding`: `finding_id` (CF-001...), `title`, `source_finding_ids` (F-... del paso 1), `source_detector_ids` (DET-... del paso 1), `mapped_techniques`, `impact`, `priority_rank`, `classification_summary`. |
| `mapped_techniques` | Cada `MitreMapping`: `technique_id` (ej. T1110), `technique_name`, `tactic`, `confidence` (high/medium/low), `rationale`. |
| `merged_or_dropped_findings` | `MergedOrDroppedFinding`: `source_finding_id`, `action` (merged/dropped), `target_finding_id`, `reason`. |
| `top_recommended_detector_ids` | Lista de ids DET-... priorizados para el informe. |
| `classification_uncertainties` | `ClassificationUncertainty`: `topic`, `description`, `impact`, `mitigation`. El backend fusiona con las del paso 1. |
| `mitre_source` | Siempre `"mcp"`. El backend sobreescribe desde el runtime. |

**Respuesta HTTP — `ClassifierAgentResponse`:**

| Campo | Para que sirve |
|-------|----------------|
| `session_id`, `classifier_output`, `answer`, `usage`, `debug` | Igual estructura que el analyzer. |
| `mitre_connection` | Fuente MITRE usada (`mcp`). |

---

### Agente 3 — Reporting

**Input al LLM:** nota de contexto (texto vs eventos) + reglas + JSON del `ReportingAgentInput`.

**`ReportingAgentInput`:**

| Campo | Para que sirve |
|-------|----------------|
| `session_id` | Id de sesion. |
| `classifier_output` | Salida completa del paso 2. Base del informe. |
| `report_context` | `ReportingContext` generado por el pipeline. |

**`ReportingContext`:**

| Campo | Para que sirve |
|-------|----------------|
| `dataset_summary` | `ReportingDatasetSummary`: `input_type`, `filename`, `row_count`, `column_count`, `risk_level_base`, `risk_score_base`. |
| `recommended_detectors` | Subconjunto de `CandidateDetector` alineado con `top_recommended_detector_ids` del clasificador. |
| `investigation_next_steps` | Del paso 1. |
| `analyzer_uncertainties` | Del paso 1. |
| `suggested_owners` | `SuggestedOwner`: `team`, `reason`. Inferido en Python a partir de tacticas MITRE de los hallazgos. |
| `reference_contexts` | Fragmentos DBIR propagados desde `analyzer_response.dbir_results`. `RetrievedContext` con `source`, `title`, `excerpt`, `page_start`, etc. Solo disponibles en pipeline completo. |

**Tools:** ninguna. El agente genera HTML solo con el contexto recibido.

**Salida del LLM — `ReportingOutput`:**

| Campo | Para que sirve |
|-------|----------------|
| `report_format` | Siempre `"html"`. |
| `report_title` | Titulo del informe. |
| `report_body` | HTML semantico completo. El backend lo envuelve con estilos en `render_report_document`. |
| `report_metadata` | Dict libre. El backend agrega `priority_findings_count`, `recommended_actions_count`, `mitre_source`. |

**Respuesta HTTP — `ReportingAgentResponse`:**

| Campo | Para que sirve |
|-------|----------------|
| `session_id`, `reporting_output`, `answer`, `usage`, `debug` | Igual estructura que los otros. |

---

### Respuestas de pipeline completo

**`PipelineResponse`** (analyzer + classifier sin reporting):

Junta `analyzer_output`, `analyzer_usage`, `analyzer_debug`, `classifier_output`, `classifier_answer`, `classifier_usage`, `classifier_debug`, `mitre_connection`.

**`ReportingPipelineResponse`** (pipeline completo):

Todo lo anterior mas `reporting_output`, `reporting_answer`, `reporting_usage`, `reporting_debug`.

---

## Endpoints principales

- `POST /analyze/analyzer` — Ejecuta solo el paso 1.
- `POST /analyze/classifier` — Ejecuta solo el paso 2 sobre un `AnalyzerOutput`.
- `POST /analyze/pipeline` — Ejecuta `Analyzer -> Classifier`.
- `POST /analyze/report` — Ejecuta solo el paso 3 sobre un `ClassifierOutput`.
- `POST /analyze/pipeline/reporting` — Ejecuta `Analyzer -> Classifier -> Reporting`. Endpoint principal de la UI.

## Logs de sesion

Se generan logs JSON de sesion en `LOG_DIR` (ej. `logs/sessions/<session_id>.json`). Cada paso del pipeline escribe un `step` con timestamp y payload. El callback de Strands tambien escribe eventos de tool request y metricas de invocacion.

Cada request de pipeline arranca con un `session_id` unico que se propaga a los tres agentes y se incluye en la respuesta HTTP. Ese mismo id es la key del archivo en disco, asi que cualquier corrida se puede reconstruir post-mortem leyendo `logs/sessions/<session_id>.json`.

## Ejemplos de input

La carpeta `ejemplosInput/` contiene inputs de prueba listos para pegar en la UI:

- `Ejemplo de riesgo Alto.txt`
- `Ejemplo de riesgo medio.txt`
- `Ejemplo de riesgo bajo.txt`
- `Ejmplo de critico.txt`
- `Ejemplo verboso.txt`

Son descripciones de ecosistema pensadas para ejercitar el modo texto del `Analyzer`. Para probar el modo datos se puede subir cualquier `csv`, `json`, `jsonl` o `log`.

Los **casos intermedios** (riesgo medio, mezcla de señales o escenarios ambiguos) le cuestan un poco más al pipeline: el LLM tarda más en cerrar hallazgos, prioridades y mapeo MITRE, y la salida puede variar más entre corridas que en escenarios claramente altos o bajos.

## Manejo de errores y validacion entre agentes

- **Validacion de salidas del LLM**: cada agente define un modelo Pydantic (`AnalyzerOutput`, `ClassifierOutput`, `ReportingOutput`) y `strands_runner` fuerza `structured_output`. Si el modelo no respeta el schema, la llamada falla explicita en lugar de propagar datos corruptos.
- **Validacion de entradas entre pasos**: `ClassifierAgentInput` y `ReportingAgentInput` se construyen en Python a partir de la salida anterior ya validada; el siguiente agente nunca lee texto libre del anterior.
- **MITRE MCP caido**: si el servidor `mitre-attack-mcp` no responde, el endpoint de classifier/pipeline devuelve `503` con mensaje claro en vez de fabricar tecnicas.
- **RAG con baja calidad**: `search_dbir` acumula `rag_quality_reports` en el debug del analyzer (`DebugTrace.rag_quality_reports`) para que el consumidor detecte resultados pobres.
- **Errores del LLM / Bedrock**: se capturan en el endpoint, se persisten en el log de sesion y se devuelven como `500` con `session_id`, para poder rastrear la corrida afectada.
- **Input inservible**: `InputParser` marca `input_type="unknown"` y el pipeline sigue en modo texto con warnings, en lugar de fallar duro.

## Limitaciones y trade-offs conocidos

Este apartado documenta los gaps reales de la POC. Son conscientes y asumidos; no son bugs.

- **Pipeline estrictamente secuencial**. El challenge pide "flujo no secuencial con puntos de validacion"; esta implementacion es un workflow lineal `Analyzer -> Classifier -> Reporting` sin loops, sin validacion humana en el medio y sin reentradas. Se eligio asi para priorizar trazabilidad y simplicidad de la POC.
- **Usuario bloqueado durante la corrida**. `POST /analyze/pipeline/reporting` es sincrono: el cliente espera a que terminen los tres agentes para recibir el HTML. No hay jobs en background, no hay `202 Accepted`, no hay polling por `session_id`.
- **Sin concurrencia util entre sesiones**. Aunque FastAPI acepta requests en paralelo, cada pipeline corre end-to-end en su propio request y el frontend no multiplexa sesiones; en la practica el usuario lanza una y espera.
- **Sin recuperacion de resultado post-ejecucion**. No existe `GET /sessions/<id>` ni almacenamiento consultable por API. Si el usuario pierde la pestania o refresca la UI antes de que termine, la respuesta se pierde; solo queda el JSON crudo en `logs/sessions/` para inspeccion manual.
- **Latencia alta, dominada por el paso 3**. Cada paso hace una llamada al LLM; el `Reporting Agent` genera HTML completo de una sola vez sin streaming y suele ser el cuello de botella. El tiempo total depende del modelo y del tamano del input, pero es del orden de varios segundos a decenas de segundos.
- **Sin streaming al frontend**. La UI no muestra progreso incremental; una vez enviado el request, el usuario ve un spinner hasta que llega el HTML final.
- **Scoring polarizado**. El `risk_score_base` combina heuristicas programaticas + interpretacion del LLM y tiende a saturar en `0.0` o `100`. Un modelo de calibracion dedicado (regresion isotonica sobre historico, o un juez LLM chico sobre los hallazgos) mejoraria la dispersion, pero el ROI no justifica meterlo en una POC; queda documentado como mejora futura.
- **Clasificacion en 3 niveles (Alto/Medio/Bajo) se apoya en el LLM**. No hay un modelo de scoring independiente que valide la decision del clasificador; se confia en la salida estructurada del modelo mas las heuristicas base.
- **Casos de riesgo intermedio**. Cuando el escenario no es claramente alto o bajo, el analisis y la clasificacion suelen exigir mas razonamiento (y a veces mas uso de tools o spans mas largos), asi que **cuestan algo mas en tiempo y en consistencia** entre corridas que los extremos.
- **DBIR solo vive en memoria durante la corrida**. Los fragmentos recuperados por `search_dbir` se propagan en RAM al `Reporting` pero no se persisten por separado; si se llama standalone a `/analyze/report`, no hay contexto DBIR.
- **MITRE MCP es dependencia dura** del paso 2; sin el no hay clasificacion.
- **Procesamiento en memoria**. El archivo subido no se stremea ni se procesa en chunks; inputs muy grandes pueden inflar memoria y tiempo de parseo.

## Supuestos y decisiones de diseno

Este apartado corresponde al entregable del challenge ("informe de supuestos, observaciones, problemas y soluciones").

- **Separacion heuristica vs LLM**. `DataProfiler` + `SecurityAnalyzer` corren en Python puro y son deterministicos. El LLM solo interpreta un contexto ya caracterizado. Motivo: reducir alucinaciones, bajar tokens y dar un piso reproducible incluso si el modelo falla.
- **Agentes con tools acotadas en vez de tool-use libre**. Las tools del Analyzer devuelven fragmentos del estado ya calculado; no hay acceso a disco ni a servicios externos fuera de `search_dbir` (RAG local sobre Chroma) y del MCP de MITRE. Motivo: controlar la superficie de llamada y el costo.
- **`Reporting` sin tools**. El paso 3 solo recibe contexto ya digerido y genera HTML; no puede relanzar analisis ni reconsultar RAG. Motivo: evitar que la etapa final reabra decisiones del clasificador.
- **Secuencial sin validacion humana**. Es un desvio consciente del ideal "no secuencial con puntos de validacion" del challenge. Para una POC, el costo de disenar UI de validacion + persistencia de estado intermedio no compensa; se deja anotado como extension natural.
- **Bedrock + Strands Agents**. Se eligio Strands por el soporte nativo de `structured_output` y hooks de tool-use; Bedrock por la disponibilidad de Claude y por aislar credenciales en AWS.
- **MITRE via MCP externo (`stoyky/mitre-attack-mcp`)**. Cumple el requisito del challenge y evita mantener un dataset local de tecnicas.
- **RAG local sobre DBIR 2025**. Chroma + reranker propio; `search_dbir` expone calidad de cada retrieval para auditabilidad.
- **Session id unico**. Propagado en request, logs, respuesta y eventos de Strands; permite reconstruir una corrida completa desde disco.
- **Configs de agentes en JSON + prompts en `.md`**. Permite versionar prompts y tool sets por separado del codigo (`app/agents/config/`).
- **Scoring no calibrado**. Aceptado para la POC; ver "Limitaciones".

## Cobertura del challenge y bonus

Checklist honesto contra el enunciado:

**Requerimientos obligatorios**

- [x] Arquitectura multiagente con 3 agentes (Analyzer / Classifier / Reporting).
- [x] Pipeline de analisis de vectores de ataque + comparativa con DBIR 2025 + detectores prioritarios.
- [x] Hasta 5 detectores prioritarios con categorizacion Alto/Medio/Bajo (via `top_recommended_detector_ids` + `impact`).
- [x] Mapeo a MITRE ATT&CK via MCP.
- [x] Reporte final con detectores, analisis de riesgos, rational y accionables (HTML).
- [~] Flujo con puntos de validacion: implementado secuencial, sin validacion humana. Ver "Limitaciones".
- [x] Manejo de errores y validacion de datos entre agentes (ver seccion dedicada).
- [x] Uso de al menos 1 MCP (`mitre-attack-mcp`).
- [x] Logs input/output por agente con `session_id` centralizado.
- [x] Dockerizacion (`docker-compose.yml`).
- [x] Informe de supuestos/observaciones/problemas (este README, secciones "Limitaciones" y "Supuestos").

**Bonus**

- [ ] Modelo local equivalente.
- [x] Frontend (React + Vite).
- [x] Validacion de calidad del RAG (`rag_quality_reports` en debug del analyzer).
- [ ] Benchmark entre modelos / prompts / embeddings.
- [~] Versionado de configs/prompts: configs en JSON y prompts en `.md` separados del codigo, sin esquema formal de versiones.

## Estado actual del caso principal

Camino recomendado para usar la aplicacion:

1. Levantar backend y frontend.
2. Abrir la UI en `http://localhost:5173`.
3. Subir archivo o pegar texto (ver `ejemplosInput/` para casos de prueba).
4. Ejecutar el pipeline completo (`Analyzer -> Classifier -> Reporting`).
5. Esperar a que termine la corrida (el request es sincrono).
6. Revisar el informe HTML generado.
