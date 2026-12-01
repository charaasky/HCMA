# HCMA Dashboard

Self-contained panel (Python stdlib only: `http.server` + `sqlite3` + `json`, no frameworks or new
dependencies) to operate the HCMA architecture.

## What it shows

- **Telemetry** (tokens in/out, cost in USD, latency p50/p95/p99, calls, cache hits).
- **Bottlenecks** (slowest calls per model/type).
- **Data flow** (input vs output tokens + timeline).
- **Memory (hippocampus)**: current/stale/unverified facts, search, and **governed deletion** (marks
  `stale` + removes authority; stays in the hash chain with `op=delete`).
- **Audit log** (`facts_log` hash chain).

## Usage

```bash
cd architecture/dashboard

# 1) optional: backfill telemetry from the historical llm_cache (once)
HCMA_DASH_LLM_CACHE_DIR=../scripts/llm_cache python3 -c \
  "from telemetry import Telemetry; print('backfill:', Telemetry('telemetry.db').backfill_llm_cache('../scripts/llm_cache'))"

# 2) start the dashboard
HCMA_DASH_TELEMETRY_DB=telemetry.db \
HCMA_DASH_MEMORY_DB=/path/to/your/memoria.db \
python3 app.py
# -> http://localhost:8787
```

## Language and translation

The page markup lives in `index.html`. Shared styles, translation catalogs,
and dashboard behavior live in `assets/dashboard.css`, `assets/catalogs.js`,
and `assets/dashboard.js` respectively. The dashboard server exposes only
these explicitly listed assets, including before login.

English is the default for new dashboard sessions and the fallback when a
translation is missing in other non-Spanish locales. An existing valid
`hcma_lang` browser preference is preserved. Spanish dynamic messages still
use their original text as keys, and Spanish falls back to that key for
compatibility; these keys and the other locale entries remain in place.
Unknown keys are displayed as-is, so they can be identified and added to the
English catalog. The catalogs are in `assets/catalogs.js`; migrating the
remaining messages to stable, language-neutral IDs is future work.

New service and VM control messages use stable `service.*` and `vm.*` IDs.
Their English and Spanish entries live together in `assets/catalogs.js`; other locales
fall back to English until translated. Keep placeholders such as `{service}`
and `{memory}` identical across translations. These labels do not change API
action names, request fields, or values. Backend-provided messages and other
dynamic dashboard text still need a separate localization review.

User role labels are translated for display, while the API continues to use
the existing `admin`, `usuario`, and `visor` values. Known authentication and
user-management errors are translated in the dashboard by exact match; the API
response is unchanged and unknown errors remain visible as returned. Other
locales use their existing translations or the English fallback.

Run `node architecture/dashboard/test_i18n.cjs` from the repository root to
check language selection, fallback, English coverage of static labels and
literal translation calls, and service/VM confirmation and request behavior.
It also checks user role values and representative authentication and user
management requests.
This does not cover all dynamically constructed keys or server-provided
messages; review those separately when changing a flow.

## Configuration

| Variable | Default | What it is |
|----------|---------|--------|
| `HCMA_DASH_PORT` | 8787 | HTTP port |
| `HCMA_DASH_TELEMETRY_DB` | `./telemetry.db` | SQLite telemetry |
| `HCMA_DASH_MEMORY_DB` | (empty) | HCMA SQLite memory (the one from `ARQ_MEMORIA_DB`) |
| `HCMA_DASH_LLM_CACHE_DIR` | `../scripts/llm_cache` | Historical cache for backfill |

## Orchestrator instrumentation

`prototype.py` already records telemetry automatically (`call_llm`, `call_vision`, `busqueda_web`):
model, tokens, latency, cost and cache hit. To make the orchestrator and the dashboard share the same
DB:

```bash
ARQ_MEMORIA_DB=/path/memoria.db \
ARQ_TELEMETRY_DB=architecture/dashboard/telemetry.db \
python3 architecture/scripts/prototype.py
```

Telemetry is **optional and fail-safe**: if the DB does not exist or recording fails, it does not
interrupt the run (ignored silently).

## Endpoints

| Route | Method | Returns |
|------|--------|----------|
| `/` | GET | UI |
| `/api/overview` | GET | telemetry + memory + timeline |
| `/api/models` | GET | tokens/cost per model and type |
| `/api/latency` | GET | percentiles + slowest calls |
| `/api/memory` | GET | facts (`?q=` filter) + stats + logs |
| `/api/memory/delete` | POST `{"key":"..."}` | governed deletion |
| `/api/backfill` | POST | populate from `llm_cache` |
| `/api/health` | GET | status |

## Files

- `telemetry.py` - SQLite recorder + aggregations (tokens/cost/latency).
- `app.py` - HTTP server + endpoints.
- `index.html` - UI (Chart.js via CDN, degrades to tables if offline).
- (instrumented) `../scripts/prototype.py` - writes telemetry.
- (added) `../scripts/sqlite_memory.py` - `delete(key)` method.
