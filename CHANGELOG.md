# CHANGELOG

Changes by area. Each entry distinguishes a **fix** (bug) from a **policy** (decision) and states how it was verified (execution versus inspection/provenance). Commits are on `main` (remote `github.com-hmca:charaasky/HMCA`).

---

## Governed LLM egress and Overview metrics (2026-12-01)

**Previous state (verified by reading the code):** the gateway bypassed all proxies and used `urllib` directly. `hcma-proxy` was unsuitable: it supported only GET/HEAD without a body and returned a hash, not the body.

- **Feature — `hcma-llm-egress`** (`scripts/llm_egress_daemon.py`, `llm-egress/`): separate daemon with another UID, socket, and nft rule; `hcma-proxy` was unchanged (Fable 5.2 ruling in `review-notes/fable_gateway_proxy.md`). The **root-owned** allowlist (`/etc/hcma/llm-egress.json`) specifies host, method, and path regex. The daemon builds headers and puts credentials in headers, never URLs. DNS and public IP are validated, connections pinned, TLS verified, redirects and streaming disabled, sizes limited, and auditing kept separately without bodies or keys. **Fail-closed:** a stopped daemon returns 503 `proxy_down`.
- **Feature — optional key custody** (`hcma-key-custody.sh`): if `/etc/hcma/llm-keys/<host>` exists, the daemon uses that key and ignores the client's.
- **Feature — gateway:** `_http()` is the sole egress point (`proxy` by default; `direct` only through `HCMA_LLM_EGRESS_MODE=direct` in `/etc/hcma/dash.env`, never through the panel; local LLM uses `local`). Every call emits an event with `trace_id`, which appears in errors (`[trace …]`).
- **Feature — Overview → LLM egress:** GET/POST, status, p50/p95 (including chat), bytes, errors by stage (`bloqueado|proxy_down|dns|connect|tls|timeout|http_4xx|http_5xx|…`), DNS/connect/TLS/TTFB timings, per-minute series, destination/model, and recent calls filtered by trace. A red banner appears in `direct` mode or when the daemon is down. Errors also appear under recent errors. Data persists in `dashboard/egreso.log` across restarts with secrets redacted.
- **Fix:** `firewall_hcma_proxy.sh` previously ran `flush ruleset`, deleting unrelated tables; it now deletes only `hcma_egreso`. `hcma-llm-egress` and `hcma-px-watcher` appear in the panel, `hcma-ctl`, and `hcma-health-check.sh`.
- **Verified by execution:** `test_llm_egress.py` (70 checks covering allowlist, auth styles, custody, chunking, 429, timeout, TLS/DNS/connect, rebinding, limits, foreign UIDs, and metrics) and `test_gateway_egreso.py` (30 checks covering proxy, fail-closed without fallback, direct, local, and credential leaks) with a local TLS upstream; 16 previous tests passed. Nft rules were tested with real packets in a disposable network namespace: packets were dropped with rules and connected after `flush`; the proxy firewall no longer deletes the LLM egress table. The daemon was started and tested for fail-closed behavior with missing UIDs or invalid configuration, ping, and blocking. DNS was tested inside the `RestrictAddressFamilies` sandbox (`systemd-run`); the panel was rendered in headless Chrome with synthetic data.
- **Not verified** (requires root/secrets): actual `deploy.sh` and systemd unit, a full request to a real provider, and whether Gemini accepts `x-goog-api-key` (recalled from documentation, not tested).
- **Explicit limitation — not yet enforcement:** the dashboard still runs as the desktop user, so nothing prevents direct `urllib` with that UID. It currently provides a single egress point, allowlist, auditing, and metrics. Enforcement requires (a) key custody **plus removal from `llm_config.json` and rotation**, and/or (b) a dedicated dashboard UID with an `skuid` rule.
- **Behavior change:** adding a provider/host now requires editing `/etc/hcma/llm-egress.json` as root. **Deploy the daemon before restarting the dashboard**, or chat fails closed with 503.

---

## Security — SSRF in the LLM gateway (2026-12-01)

Integrates Copilot autofixes (code scanning #9 and #2) and closes the gaps they left.

- **Fix (#9):** `_is_google` compared URL substrings (`evil.com/?x=generativelanguage...` passed as Google); it now compares the parsed hostname.
- **Fix (#2):** `_list_models` rejects non-public destinations (`localhost`, `*.internal`, `*.local`, private/loopback/link-local IPs, and hostnames resolving to them, e.g. `169.254.169.254`).
- **Coverage fix:** only `_list_models` had the filter; `_post` (the chat path carrying the API key) still checked only the scheme. Both now use `_ssrf_target_allowed`.
- **DNS rebinding fix:** checking a host before connecting left a TOCTOU window: DNS could return a public IP for the check and a private one for the connection. `_opener()` now uses `_PinnedHTTPSConnection`: it resolves the host, requires **all** IPs to be public, and connects to that IP; SNI and certificate verification still use the hostname.
- **Test:** `dashboard/test_ssrf_gateway.py` runs without network by patching `socket`. Mutation verification: reverting `_post` to `_scheme_allowed` fails eight checks.
- **Verified by execution:** real HTTPS to `openrouter.ai` (certificate and SNI OK) and ten passing gateway tests.
- **Out of scope / unverified:** `scripts/prototype.py` has four `urlopen` calls with its own outgoing requests and does not use this filter. If an HTTPS proxy is configured in the environment, tunnel pinning is skipped; the proxy resolves the host and is treated as trusted infrastructure.

---

## Dashboard — observability, performance, and control (2026-11-30)

### Store: stop agent write loop and dashboard dogpile (`fe24a76`)
- **Root-cause fix:** `agent_vsock.py` wrote `agente.demo` every five seconds (connect→estado→propuesta_write→close), producing 75k `facts_log` rows and a 396 MB WAL. It now keeps a persistent connection, performs one read-only `leer_clave` operation on connection, and remains idle until the monitor closes the peer (120 s idle). It does not write to the store.
- **Fix:** `kernel_observer.py` opened and closed a session (two writes) per auditd line batch; it now reuses a connection and reopens once if the monitor closes it.
- **Dogpile fix:** `_ttl` is now single-flight per key using double-checked locking. Previously, simultaneous expiry during parallel endpoint polling triggered N scans of the same key; py-spy showed three or more threads in `_memory_events`/`_verify_chain`. TTL: overview/memory 30 s, events/SOC 60 s.
- **Measured on the real DB:** `_memory_soc` 2.9 s, `_memory_events` 0.42 s, `_verify_chain` 0.22 s over 76k facts.
- **Pending, not automatic:** prune the 76k accumulated demo facts.

### ngspice connector: execute netlist and report parsing honestly (`a9d1920`)
- **Fix:** `conector_ngspice` validated the netlist against an allowlist but ignored it, returning `fc_simulada_Hz` from a fixed RC circuit (approximately 159 Hz, unrelated to the agent's netlist).
- **Fix:** `simulator.parsear_netlist()` runs `ngspice -b` in a sandbox and reports whether it parses. `conector_ngspice` returns honest observables (`netlist_validada/ejecutada/parse_ngspice`) without inventing a physical metric. Verified: it distinguishes valid and invalid netlists.

### vsock: launch.py docstring aligned with per-port model (`b3ecb10`)
- **Documentation:** `config.json` supplies the base UDS (`vsock.uds_path=/run/hcma/vsock.sock`); Firecracker maps each port to `<base>_<puerto>` and the monitor listens on the per-port socket (`HCMA_VSOCK_UDS=/run/hcma/vsock.sock_5000`). Firecracker binds the base socket and does not unlink it when killed, hence `_limpiar_uds_stale`.

### Containment: px-watcher visible/controllable and auto-started (`f3b1b21`)
- **Fix:** `hcma-px-watcher` (alerts.jsonl → monitor and physical cutoff) was invisible to the panel and `hcma-ctl`, and remained stopped due to px-motor's `BindsTo` (which stops, not starts).
- **Fix:** `WantedBy` makes Firecracker want px-motor and px-motor want px-watcher, starting the chain automatically after `systemctl enable` and redeployment. The watcher is included in the panel and `hcma-ctl` allowlist.

### High CPU: cache memory/telemetry aggregates (`8b64ded`)
- **Fix:** `/api/overview` and `/api/memory*` recalculated `_verify_chain()` (rehashing 75,884 `facts_log` entries), `_memory_events()`, and `_memory_soc()` (full scan plus SOC) on every request without caching, causing sustained 229% CPU and `Broken pipe`.
- **Fix:** five-second TTL (`_ttl`) for `/api/overview`, `/api/memory` (without search only), `/api/memory/events`, `/api/memory/soc`, and `/api/memory/documentos`.
- **Fix:** read-only `HCMAMemoriaSQLite.close()` no longer runs `_anclar()` or `wal_checkpoint`; a reader anchors nothing. Previously it ran `MAX(seq)` plus a checkpoint that failed on read-only access.
- **Verified:** `py_compile` and real counts (`facts=75883`, `facts_log=75884`). Fable 5.2 agreed with the cause and fix: per-request cost, not polling frequency.

### Service journal and action result logging (`75a61fa`)
- **Fix:** "restart" did not show why a service died: the dashboard lacked the `adm`/`systemd-journal` group and the error appeared only as a transient toast.
- **Feature:** `hcma-ctl journal <servicio>` runs journalctl as root via sudo NOPASSWD with an allowlist including read-only `hcma-dashboard`. `estado_servicios()` falls back to this helper when direct reading is unavailable and exposes `journal_helper`.
- **Feature:** `accion_servicio()` logs the result (`ok`/`FALLÓ`) to stderr in the dashboard journal. The panel refreshes after both success and failure.
- **Deployment pending:** reinstall `/usr/local/sbin/hcma-ctl` as root and restart the dashboard.

### Charts: flicker removed (`c50c5b4`)
- **Fix:** `line()`/`bar()`/`multiLine()` now update in place with `animation:false` instead of `destroy()` plus `new Chart()` on each poll. Five Overview charts were recreated every eight seconds, and `c_recursos` every two seconds, causing flicker.
- **Fix:** `_send_html`/`_send` now send `Cache-Control: no-store`; browsers had served old JS.
- **Fix:** `loadSistema` does not clear the chart when the series is empty after restart.
- **Verified:** `node --check` and `py_compile`. Browser verification was not performed; it requires a restart and hard refresh.

### Service observability and lifecycle control (`4cde2d0`)
- **Feature:** `scripts/hcma_services.py` exposes read-only state of six HCMA services (`systemctl show`) and control (`accion_servicio`), via `GET /api/servicios` and admin `POST /api/servicio/accion`.
- **Feature:** `deploy/hcma-ctl` and `deploy/sudoers.hcma-dashboard` provide restart/stop/start with a closed allowlist. The HCMA services panel appears in Overview.
- **Feature:** `/api/errores` provides a JSON-lines ledger, filtering benign BrokenPipe/ConnectionReset events.
- **Verified:** `estado_servicios()` works; `accion_servicio` fails closed without the installed helper.

### Performance: remove blocking I/O from request path (`a5e2b0b`)
- **Fix:** `_sistema()` removed `psutil.cpu_percent(interval=0.1)` (100 ms sleep) and three `process_iter` scans (~200 ms). CPU% now comes from a background collector; RSS comes from one cached scan.
- **Fix:** `_serie_recursos` caches 1m/1h downsampling; previously it rescanned up to 86,400 samples.
- **Fix:** `_components` (10 s TTL) and `hcma_services` cache `systemctl show` and obtain CPU from psutil.
- **Measured:** warm `/api/servicios` dropped from ~66 ms to ~0.5 ms. Migration to Go was unnecessary: the bottleneck was I/O, not computation.

### VM (Firecracker): selectable, editable parameters (`7d35351`)
- **Feature:** `deploy/hcma-ctl` was rewritten in Python as the sole trust boundary and adds `vm-get`/`vm-set`: validate bounds, atomically write `machine-config`, regenerate `MemoryMax`/`CPUQuota` drop-ins, and restart with rollback.
- **Feature:** `scripts/vm_config.py`, `GET/POST /api/vm/config`, `firecracker/generate_config.py`, and `deploy.sh` with `HCMA_VM_VCPU/MEM/SMT`; a "VM (Firecracker)" panel was added.
- **Latent fix:** `MemoryMax=512M` with a 512 MiB guest left zero overhead and risked cgroup OOM kill; it is now `mem+64M`.
- Fable 5.2 ruling (`review-notes/fable_vm_params.md`): Go/Rust is overkill because the real cost is Firecracker boot.

### Human signature: pin mismatch and epoch binding (`f010725`)
- **Bug 1 fix:** `hcma-setup.sh` pinned `sha256(hex ASCII)` while runtime expected `sha256(32 bytes binarios)`, rejecting 100% of signatures. It now pins binary bytes, validates 64 hex characters, and migrates the legacy format.
- **Bug 2 fix:** `human_signature_cli._firmar_nucleo` duplicated the payload without `epoca`. It now delegates to `action_governance.firmar_accion(..., epoca=...)` as the single source of truth and reads the epoch fail-closed.
- **Verified end to end:** an epoch signature verifies with `epoca=0` and rejects `epoca=1/None`; `test_signer_oracle` passed 6/6. Fable 5.2 ruling: `review-notes/fable_pin_epoch.md`.

### Health check: repository/deployment divergence (`bdb2db1`)
- **Feature:** `hcma-health-check.sh` compares the five signature modules byte for byte (`cmp -s`) between the repository and `/var/lib/hcma-monitor/lib/`. It fails if modules differ or are missing; redeploy to remediate.

### Deployment: enable audit watcher (`4ce905f`) and UID comments
- **Fix:** `firecracker/deploy.sh` installed `hcma-audit-watcher.service` without `enable`/`start`. It now enables and starts it; `hcma-health-check.sh` checks it.
- **Cleanup:** comments mentioning "UID 997/999/102" now clarify that these are **preferred** UIDs, resolved automatically in `/etc/hcma/uids.env`. Firewall/proxy resolve them using `id -u`; the code does not hardcode UIDs.

---

## Containment — Firecracker and px-motor (eBPF) (2026-11-30)

### Firecracker: remove stale vsock UDS before startup (`44662e0`)
- **Fix:** after containment `systemctl stop`/SIGTERM, Firecracker left `vsock.uds_path` (`/run/hcma/vsock.sock`) linked. The next start failed with `Address in use` (OS error 98) and `exit=1`. `launch.py` now unlinks it best-effort before launching, as the monitor does for its own socket.
- **Root cause (deployment gap):** the deployed px-motor policy expected UID 995, but `hcma-firecracker` had UID 102 because `hcma-proxy` had already taken 995. This caused false `ESCAPE_UID` every 30 s, and the watcher stopped Firecracker and px-motor. Redeploying `px-motor/deploy.sh` regenerates the policy with the real UID (102). Verified using `hcma-ctl journal hcma-firecracker`/`hcma-px-motor`.
- **Bug 1 fix:** `firecracker/deploy.sh` created `hcma-firecracker` without a fixed `--uid`, but `generate_policy.py` assumed `PXMOTOR_UID=995`. If the OS assigned a different free UID (102 here), px-motor subject pinning broke and produced false ESCAPE_UID. It now prefers fixed UID 995 with fallback, and the actual UID is resolved dynamically (`id -u` during deployment and `pwd.getpwnam` in policy generation).
- **Bug 2 fix:** `generate_policy.py` emitted alerts to `alerts.jsonl` but nobody read them, detecting without acting. New `px_observer.py`, the monitor operation `procesar_log_px`, and `hcma-px-watcher.service` tail the JSONL and register, block, and quarantine the incident.
- **Bug 3 fix:** the `px-motor/deploy.sh` smoke check ran `-policy-check -policy-state policy.serial` before starting the service, consuming/pinning the serial. It now uses a temporary copy without touching real anti-rollback state.
- **Physical cutoff (Bug 2 supplement):** logical blocking and quarantine do not stop the VMM process. `PXMOTOR_MODE` now defaults to `kill` (in-kernel SIGKILL to the offender), and `hcma-px-watcher` redundantly runs `systemctl stop hcma-firecracker` on an ESCAPE_* alert. The kill stops the process and the incident remains auditable.

## Selector — lexicographic objective (2026-11-29)

- **Fix:** ten targets were outside the band (0.1 µF fine grid, 189.5–190.4 µF band) because of the "single adjustment component" rule.
- **Policy:** minimum components within band (Fable §7duodecies) plus deterministic decomposition. 90/357 reference-grid entries change their component lists; none corrects a tolerance failure on that grid.
- **Regeneration:** one golden updated (1f/190). Pipeline tests were not run because ngspice was absent; independence was verified by inspection.

---

## Pending operations and integration

1. `sudo systemctl enable --now hcma-audit-watcher.service` (the deployment fix is not retroactive).
2. `sudo sh hcma-setup.sh` to migrate the legacy pin to canonical form.
3. Install the root helper: `install ... deploy/hcma-ctl /usr/local/sbin/` plus sudoers, enabling service and VM control.
4. LLM retry (2×): **not implemented**; this belongs to the agent/governance layer, not the dashboard.
5. **Copilot security fixes:** present in `~/Documentos/HMC` (branch `develop`, e.g. `624ee3b` "block SSRF in URL ingestion") with uncommitted changes in `component_selector.py`/`test_selector.py`. They are **not** in `~/HMCA` (canonical); integration remains pending without overwriting this work.
