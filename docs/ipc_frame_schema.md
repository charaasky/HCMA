# IPC Frame Schema — canales de egreso (issue #184)

Contrato de los frames IPC de egreso. Distingue **dos dominios con riesgo de migración distinto**:

- **Envelope** — metadata de transporte entre el monitor y el daemon de egreso. **NO firmado**; se
  puede renombrar sin romper nada.
- **Intent canónico** — objeto que cruza la frontera, se **hashea y firma** (`canonical_intent.py`).
  Renombrar sus keys rompe `canon_intent()` y **toda firma/autorización/snapshot existente**.

## Convención de versión

Los tres canales de egreso versionan su envelope con `"v": 1` en el diccionario `meta`/frame:

| Canal | Frame |
|---|---|
| `llm-egress` | `{"v": 1, "op": ...}` (meta + body split) |
| `mcp-egress` | `{"v": 1, "op": ..., "intent": {...}, "nonce", "epoch", "action_hash"}` (meta + body split) |
| `hcma-proxy` | `{"v": 1, "intent": {...}, "nonce", "epoch", "action_hash"}` (un solo JSON) |

El framing (meta+body vs JSON único) **no se unifica en #184**; solo se alinea el `"v": 1` y los
nombres de keys.

---

## Envelope v1 — keys canónicas (inglés)

### Request

| Key | Tipo | Significado | Legacy (dual-accept) |
|---|---|---|---|
| `v` | int | versión de envelope (`1`) | — |
| `intent` | dict | intent canónico (firmado) | — |
| `nonce` | str | nonce de la autorización consumida | — |
| `epoch` | int | época (binding anti-restore) | `epoca` |
| `action_hash` | str | hash canónico de la acción | `hash_accion` |

### Response (`hcma-proxy`)

| Key | Tipo | Significado | Legacy |
|---|---|---|---|
| `ok` | bool | éxito | — |
| `blocked` | bool | egreso denegado (fail-closed) | `bloqueado` |
| `detail` | str | detalle del resultado/error | `detalle` |
| `snapshot` | dict | evidencia content-addressed (solo éxito) | — |
| `snapshot.redirect_not_followed` | bool | 3xx fue resultado, nunca seguido | `redirect_no_seguido` |
| `snapshot.hash_bytes` / `n_bytes` / `status` / `content_type` / `hash_intent` / `timestamp` | — | campos del snapshot | — |

**Regla de dual-accept (request):** los daemons aceptan la key canónica (`epoch`/`action_hash`) y
la legacy (`epoca`/`hash_accion`); si llegan **ambas** en el mismo frame, el daemon **falla cerrado**
(no se adivina cuál manda). Patrón equivalente a `_accept_legacy_state_keyword` (`hcma_proxy.py`).

**Regla de respuesta:** `detail`/`blocked`/`redirect_not_followed` reemplazan a sus keys legacy. Al
desplegarse monitor+proxy del mismo repo, no se mantiene shim eterno en la respuesta: los callers y
tests se actualizan en el mismo cambio.

---

## Intent canónico — `schema: 1` (congelado)

Estas keys entran en `canon_intent()` (`json.dumps(sort_keys=True, separators=(",", ":"))`) y por lo
tanto en el hash firmado. **Se congelan en `schema: 1`**; el rename a inglés se difiere a un
`schema: 2` con migración.

### HTTP (`canonical_intent.HTTP_FIELDS`)

| Key | Tipo | Nota |
|---|---|---|
| `schema` | int | nivel de esquema (`1`) |
| `tipo` | str | `"http"` (frozen legacy Spanish) |
| `metodo` | str | `"GET"`/`"HEAD"` (frozen) |
| `scheme` | str | `"https"` |
| `host` | str | punycode, exacto |
| `puerto` | int | `443` (frozen) |
| `path` | str | reensamblado a mano (sin `?`/`#`) |
| `query` | list | parámetros tipados |

### Query item (`canonical_intent._normalize_query`)

| Key | Tipo | Nota |
|---|---|---|
| `clave` | str | key de query (frozen) |
| `valor` | str/int/float | valor (frozen) |
| `tipo` | str | `"string"`/`"int"`/`"float"` (frozen) |
| `max_len` | int | tope de longitud |

### MCP (`canonical_intent.MCP_FIELDS`)

| Key | Tipo | Nota |
|---|---|---|
| `schema` | int | `1` |
| `tipo` | str | `"mcp"` (frozen) |
| `server_id` | str | ID catalogado |
| `tool` | str | tool catalogada |
| `hash_schema` | str | `sha256:<64 hex>` pineado |
| `args` | dict | args completas (sin resúmenes) |

---

## Test de contrato

- `test_ipc_frame_schema.py` — congela `HTTP_FIELDS`/`MCP_FIELDS` y verifica las keys de respuesta
  del envelope (`detail`/`blocked`/`redirect_not_followed`).
- `test_proxy_daemon_frame.py` — dual-accept + fail-closed del request del envelope.
