# hcma-mcp-egress — egreso MCP gobernado (daemon aparte)

## Qué es y por qué un daemon aparte

HCMA puede invocar herramientas MCP externas (búsqueda, documentación, datos) para **contrastar** la
respuesta del LLM. No es un verificador: es **grounding** — una fuente de evidencia más, como
buscar en internet. El LLM **nunca** llama MCP directo (el microVM no tiene red); HCMA lo invoca de
forma gobernada y le inyecta el resultado como contexto pre-LLM.

Por qué NO se extendió `hcma-proxy` (dictamen Fable 5.2, opción A):

| | `hcma-proxy` | `hcma-mcp-egress` |
|---|---|---|
| métodos | GET/HEAD sin body | POST + body JSON-RPC |
| devuelve | hash de snapshot (no contenido) | contenido (resultado) |
| allowlist | paths de host público | tools PINEADAS por `hash_schema` |
| UID / socket | hcma-proxy / `/run/hcma-proxy/proxy.sock` | hcma-mcp-egress / `/run/hcma-mcp-egress/mcp.sock` |

Extender el proxy habría roto sus invariantes (bytes salientes = función del intent, no devuelve
cuerpo, un solo UID).

## Modelo de seguridad

1. **Catálogo gobernado** (`mcp_catalog.py`, en el store): decide QUÉ `server_id`/`tool` es
   invocable. Estados `descubierto→pineado→revocado` (server) y
   `descubierta→pineada→deriva|revocada` (tool). Solo un humano pinea/revoca.
2. **Hash del contrato**: `hash_schema = sha256({name, description, inputSchema})`. La DESCRIPCIÓN
   es el vector de inyección de prompt; cualquier edición silenciosa cambia el hash y el daemon
   **bloquea** (deriva) antes de tocar la red.
3. **Red root-owned**: `server_id → host/port/path/auth/key_file` vive en `/etc/hcma/mcp.json`
   (root). El daemon (UID `hcma-mcp-egress`) lo lee en modo lectura; las credenciales pueden estar
   custodiadas en `/etc/hcma/mcp-keys/<server>` (0700). Nunca en el store ni en `llm_config.json`.
4. **Egreso endurecido**: DNS exacto → todas las IPs públicas (reusa `hcma_proxy._validar_ip_no_bloqueada`)
   → conexión pinned a la IP validada (anti rebinding) → TLS con verificación de cert+hostname →
   sin redirects → deadline total + topes (args 256 KiB, respuesta 2 MiB). Solo IPv4.
5. **Fail-closed**: config ausente/inválida ⇒ el daemon no arranca; server/tool no pineada, hash
   distinto o args incompletas ⇒ bloqueado. SO_PEERCRED autentica al cliente (solo el dashboard).

## Autorización: SIEMPRE humana (política)

Igual que `http`, cada `tools/call` exige una autorización humana vigente, de un solo uso, atada al
hash del intent canónico, con nonce + binding de época. No hay plantillas a riesgo 0 para MCP. El
camino es `monitor_facade._op_pedir_egreso` (rama `mcp`), que valida → autoriza → consume atómico →
reenvía al daemon.

## Monitorización: qué sale por ahí

Dos artefactos, igual que el proxy (ninguno guarda valores de args ni credenciales):

- **Ledger de ejecución** (`execution_ledger.py`, hash-chained, append-only): una entrada por
  `tools/call` con `tool_id="mcp"`, `hash_accion` (identidad content-addressed del intent canónico),
  `nonce` y `época`. `HCMA_EJECUCION_LEDGER` lo activa (p. ej. `/var/lib/hcma-mcp-egress/ledger/ejecucion.log`).
- **Auditoría JSONL** (`/var/lib/hcma-mcp-egress/audit.jsonl`): `ts`, `peer_uid`, `op`, `server_id`,
  `tool`, `hash_schema`, `arg_keys` (CLAVES de los argumentos, no sus valores), `n_args`,
  `sha256_args`, `n_out`, `sha256_in`, `status`, `timings`, `error`. Nunca los valores de args.

Para ver en caliente: `tail -f /var/lib/hcma-mcp-egress/audit.jsonl` (y el ledger con su `.head`).

## Uso paso a paso

```sh
# 1) desplegar (crea usuario, código, config vacía, firewall nft, systemd, grupo del dashboard)
sudo sh arquitectura/mcp-egress/deploy.sh

# 2) configurar la RED de un server (root). No tocar 'tools' a mano: lo hace el catálogo.
sudoedit /etc/hcma/mcp.json
#   { "servers": { "proveedor-docs": { "host": "mcp.proveedor.com", "port": 443,
#       "path": "/mcp", "auth": "bearer", "key_file": "/etc/hcma/mcp-keys/proveedor-docs" } },
#     "tools": {} }

# 3) (opcional) custodiar la credencial: solo legible por el daemon
sudo sh -c 'printf "SECRETO" > /etc/hcma/mcp-keys/proveedor-docs && chown hcma-mcp-egress /etc/hcma/mcp-keys/proveedor-docs && chmod 600 /etc/hcma/mcp-keys/proveedor-docs'

# 4) gobernar el catálogo (dashboard / socket de gobernanza, ops listar_mcp/descubrir/pinear...):
#    descubrir_mcp_server {server_id} → pinear_mcp_server {server_id}
#    registrar_mcp_tool {server_id, tool, input_schema, descripcion} → pinear_mcp_tool {...}

# 5) materializar el snapshot PINEADO al archivo root que lee el daemon (tools)
#    (el store no lo ve el daemon; este paso lo hace root con el export del catálogo)
python3 - <<'PY'
import sys; sys.path.insert(0, "arquitectura/scripts")
from sqlite_memory import HCMAMemoriaSQLite
import mcp_catalog as MC
m = HCMAMemoriaSQLite("/var/lib/hcma-monitor/memoria.sqlite")  # ruta real del store
snap = MC.snapshot_pineado(m)["tools"]
import json
cfg = json.load(open("/etc/hcma/mcp.json"))
cfg["tools"] = snap
json.dump(cfg, open("/etc/hcma/mcp.json", "w"), indent=2, ensure_ascii=False)
PY
sudo systemctl restart hcma-mcp-egress.service

# 6) probar test connection (initialize, sin tools/call)
python3 - <<'PY'
import sys; sys.path.insert(0, "arquitectura/scripts")
import mcp_egress_client as C
print(C.ping())
print(C.inicializar("proveedor-docs"))
print(C.listar_tools())
PY
```

### Invocar una tool (desde el agente, gobernado)

El agente manda `pedir_egreso` con un intent MCP canónico (previa autorización humana):

```json
{ "tipo": "pedir_egreso", "intent": {
    "schema": 1, "tipo": "mcp", "server_id": "proveedor-docs",
    "tool": "search_docs", "hash_schema": "sha256:<64 hex del contrato pineado>",
    "args": { "q": "..." } } }
```

El monitor valida `hash_schema` contra el catálogo, exige autorización humana, consume atómico y
reenvía al daemon, que verifica de nuevo el `hash_schema` contra `/etc/hcma/mcp.json` y ejecuta.

## Relación con la poda de alucinaciones (importante)

MCP **no** entra en `VERIFICADORES` (`llm_gateway.py`), la poda post-LLM. Esa lista solo acepta
chequeos deterministas con ground truth local; un server remoto no puede otorgar `llm_verificado_mec`
y un `fallo` de MCP no debe suprimir una respuesta correcta. MCP se inyecta **pre-LLM** como
evidencia (patrón `chunks_block`/`context_block`), con señal `body["mcp"]` y procedencia propia
(`llm_grounded_mcp`, sigue siendo *unverified*). La poda corre después, intacta. Ese grounding (M4)
se cablea en `llm_gateway.chat_completions`, no en el daemon.
