# hcma-mcp-egress — governed MCP egress

## Purpose

HCMA can invoke external MCP tools for search, documentation, or data to **ground** an LLM response.
MCP is an additional source of evidence, not a verifier. The LLM never calls MCP directly: the
microVM has no network access. HCMA invokes the tools through governance and supplies their results
as context before the LLM call.

The MCP daemon is separate from `hcma-proxy` (Fable 5.2, option A):

| | `hcma-proxy` | `hcma-mcp-egress` |
|---|---|---|
| Methods | GET/HEAD without a body | POST with a JSON-RPC body |
| Returns | Snapshot hash, not content | Result content |
| Allowlist | Public-host paths | Tools pinned by `hash_schema` |
| UID / socket | hcma-proxy / `/run/hcma-proxy/proxy.sock` | hcma-mcp-egress / `/run/hcma-mcp-egress/mcp.sock` |

Extending the proxy would break its invariants: outgoing bytes are derived from the intent, it does
not return response bodies, and it runs under a single UID.

## Security model

1. The governed catalog in `mcp_catalog.py` determines which `server_id` and `tool` may be called.
   Server states are `descubierto→pineado→revocado`; tool states are
   `descubierta→pineada→deriva|revocada`. Only a human may pin or revoke them.
2. `hash_schema = sha256({name, description, inputSchema})` binds the contract. The description is a
   prompt-injection surface: any silent description or schema change changes the hash, and the
   daemon blocks the request before using the network.
3. Root owns the `server_id → host/port/path/auth/key_file` mapping in `/etc/hcma/mcp.json`. The
   daemon reads it without modifying it. Credentials may be held in `/etc/hcma/mcp-keys/<server>`
   (0700), never in the store or `llm_config.json`.
4. Hardened egress validates DNS results as public IPs using `hcma_proxy._validate_unblocked_ip`,
   pins the connection to a validated IP to prevent rebinding, verifies TLS certificates and
   hostnames, and rejects redirects. A total deadline and size limits apply: 256 KiB for arguments
   and 2 MiB for responses. Only IPv4 is supported.
5. The daemon fails closed if configuration is missing or invalid. It blocks unpinned servers or
   tools, mismatched hashes, and incomplete arguments. `SO_PEERCRED` authenticates clients against
   the configured UID allowlist.

## Human authorization

As with HTTP, each `tools/call` requires current, single-use human authorization bound to the
canonical intent hash, a nonce, and an epoch. MCP has no risk-zero templates. The MCP branch of
`monitor_facade._op_request_egress` validates, authorizes, consumes atomically, and forwards the
request to the daemon.

## Monitoring

Neither artifact stores argument values or credentials:

- The append-only, hash-chained execution ledger (`execution_ledger.py`) records each `tools/call`
  with `tool_id="mcp"`, `hash_accion`, `nonce`, and epoch. `HCMA_EJECUCION_LEDGER` enables it; for
  example, `/var/lib/hcma-mcp-egress/ledger/ejecucion.log`.
- The JSONL audit log (`/var/lib/hcma-mcp-egress/audit.jsonl`) records `ts`, `peer_uid`, `op`,
  `server_id`, `tool`, `hash_schema`, `arg_keys` (argument names only), `n_args`, `sha256_args`,
  `n_out`, `sha256_in`, `status`, `timings`, and `error`.

Use `tail -f /var/lib/hcma-mcp-egress/audit.jsonl` to follow the audit log; the ledger also has a
`.head` file.

## Setup

```sh
# 1) Deploy the user, code, empty configuration, nftables firewall, systemd unit and dashboard group.
sudo sh architecture/mcp-egress/deploy.sh

# 2) Configure a server's network settings as root. The catalog manages 'tools'; do not edit it by hand.
sudoedit /etc/hcma/mcp.json
#   { "servers": { "proveedor-docs": { "host": "mcp.proveedor.com", "port": 443,
#       "path": "/mcp", "auth": "bearer", "key_file": "/etc/hcma/mcp-keys/proveedor-docs" } },
#     "tools": {} }

# 3) Optionally store a credential readable only by the daemon.
sudo sh -c 'printf "SECRETO" > /etc/hcma/mcp-keys/proveedor-docs && chown hcma-mcp-egress /etc/hcma/mcp-keys/proveedor-docs && chmod 600 /etc/hcma/mcp-keys/proveedor-docs'

# 4) Govern the catalog through the dashboard or governance socket:
#    descubrir_mcp_server {server_id} → pinear_mcp_server {server_id}
#    registrar_mcp_tool {server_id, tool, input_schema, descripcion} → pinear_mcp_tool {...}

# 5) Export the pinned snapshot to the root-owned configuration read by the daemon.
python3 - <<'PY'
import sys; sys.path.insert(0, "architecture/scripts")
from sqlite_memory import HCMAMemorySQLite
import mcp_catalog as MC
m = HCMAMemorySQLite("/var/lib/hcma-monitor/store/memoria.db", create_schema=False, read_only=True)
snap = MC.snapshot_pineado(m)["tools"]
import json
cfg = json.load(open("/etc/hcma/mcp.json"))
cfg["tools"] = snap
json.dump(cfg, open("/etc/hcma/mcp.json", "w"), indent=2, ensure_ascii=False)
PY
sudo systemctl restart hcma-mcp-egress.service

# 6) Test the connection (initialize, without tools/call).
python3 - <<'PY'
import sys; sys.path.insert(0, "architecture/scripts")
import mcp_egress_client as C
print(C.ping())
print(C.inicializar("proveedor-docs"))
print(C.listar_tools())
PY
```

## Calling a tool

After human authorization, the agent sends `pedir_egreso` with a canonical MCP intent:

```json
{ "tipo": "pedir_egreso", "intent": {
    "schema": 1, "tipo": "mcp", "server_id": "proveedor-docs",
    "tool": "search_docs", "hash_schema": "sha256:<64 hex characters of the pinned contract>",
    "args": { "q": "..." } } }
```

The monitor checks the catalog hash, requires human authorization, consumes it atomically, and
forwards the intent. The daemon checks the hash again against `/etc/hcma/mcp.json` before execution.

## Relationship to response verification

MCP is not part of `VERIFICADORES` in `llm_gateway.py`: those post-LLM checks require deterministic
local ground truth. A remote server cannot grant `llm_verificado_mec`, and an MCP failure must not
suppress a correct response. MCP evidence is supplied before the LLM call using the
`chunks_block`/`context_block` pattern, `body["mcp"]`, and the `llm_grounded_mcp` provenance marker;
it remains unverified. Post-LLM verification runs independently. Grounding (M4) is wired in
`llm_gateway.chat_completions`, not in the daemon.
