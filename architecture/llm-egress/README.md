# hcma-llm-egress — governed HTTPS egress for the LLM gateway

The dashboard gateway (`dashboard/llm_gateway.py`) reaches LLM providers (POST
`/chat/completions`, GET `/models`) **through this daemon**, rather than calling `urllib` directly.

```text
dashboard (gateway) ──unix──▶ hcma-llm-egress ──TLS──▶ provider
   _http()  [metrics]          root-owned allowlist       (validated, pinned public IP)
```

## Why a separate daemon instead of `hcma-proxy`

`hcma-proxy` is deliberately minimal: it supports only GET/HEAD without a body and returns a hash,
not the response body. Chat needs POST requests with prompts and response bodies. Extending the
proxy would break its invariants, so this daemon has **a separate UID, socket, and nft rule**;
only public IP validation (`hcma_proxy._validar_ip_no_bloqueada`) is shared. See the review note
`review-notes/fable_gateway_proxy.md`.

## What it provides

| Area | Behavior |
|---|---|
| Destinations | Root-owned allowlist at `/etc/hcma/llm-egress.json`: exact host, method, and path regex. Unlisted public hosts are blocked. |
| Headers | The daemon constructs allowlisted headers. Credentials use the host's header style (`bearer`, `x-api-key`, or `x-goog-api-key`), never the URL. |
| Network | Exact DNS, public IPs only, connection pinned to the validated IP against rebinding, verified TLS, and no redirects. |
| Limits | 2 MiB request, 16 MiB response, total deadline, no streaming (`stream:true` is rejected), and eight concurrent connections. |
| Fail-closed | If the daemon is down, chat returns **503 `proxy_down`**. There is no automatic fallback. |
| Audit | `/var/lib/hcma-llm-egress/audit.jsonl` records trace_id, uid, host/path, status, sizes, SHA-256, and stage timings. It never records the body or key. |

## Limits

- **This is not enforcement yet.** The dashboard runs as the desktop user; `SO_PEERCRED`
  authenticates that user, who can still call `urllib` directly under the same UID. It currently
  provides a single egress point, destination allowlist, audit, and metrics.
- Enforcement requires key custody (`hcma-key-custody.sh`: the daemon uses its own key and ignores
  the client's key), with the key **removed from `llm_config.json` and rotated**, and/or a dedicated
  dashboard UID with an `skuid` rule blocking external egress. Neither is enabled by default.
- Streaming is unavailable. The panel cannot change the host; adding a provider requires root to
  edit `/etc/hcma/llm-egress.json`.

## Install

```sh
sudo sh architecture/llm-egress/deploy.sh      # user, code, allowlist, unit, firewall, dashboard
```

Deploy the daemon **before restarting the dashboard** with this code. Otherwise chat fails closed
with 503 until the daemon is running, and the Overview tab shows the failure in red.

## Modes (`/etc/hcma/dash.env`, root; never configured from the panel)

- `HCMA_LLM_EGRESS_MODE=proxy` is the default; unknown values resolve to `proxy`.
- `HCMA_LLM_EGRESS_MODE=direct` explicitly bypasses the daemon. Overview displays a red banner and
  each call records `via=direct`.
- A local LLM (`http://127.0.0.1:…`) always uses a direct connection (`via=local`).

## Key custody (optional)

```sh
sudo sh architecture/llm-egress/hcma-key-custody.sh openrouter.ai     # read key from stdin
```

## Metrics

Overview → “LLM egress” shows GET/POST, status, p50/p95, bytes, stage errors
(`bloqueado|proxy_down|dns|connect|tls|timeout|http_4xx|http_5xx|…`), a per-minute series, and
recent calls filterable by `trace_id`. Errors also appear in “Recent errors” with `trace=<id>`;
the same ID appears in the chat error (`[trace …]`) and daemon audit.

## Tests

`scripts/test_llm_egress.py` covers the daemon, client, and metrics;
`dashboard/test_gateway_egreso.py` covers gateway-to-daemon behavior, fail-closed handling, and
credential leaks. No real network is used: the upstream is a local TLS server.
