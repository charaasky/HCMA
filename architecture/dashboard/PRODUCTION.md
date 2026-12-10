# HCMA dashboard — production setup

The dashboard is **read-only over the store**, and the “Rehabilitate” button **forwards requests to
the monitor**, the single writer. Root-level system permissions are still required for the dashboard
to read the real store and connect to the governance socket.

## Implemented behavior

- `sqlite_memory.HCMAMemorySQLite(..., read_only=True)` opens the store with `mode=ro`; any
  `write` fails with `OperationalError` (defense in depth).
- In `app.py`, `_memory()` opens the store read-only. `POST /api/incidentes/rehabilitar` does NOT
  write to the store: it sends `revisar → parchear → rehabilitar` to the monitor over the socket
  (`_rehabilitar_via_monitor`).
- `hcma-dashboard.service` specifies:
  - `HCMA_DASH_MEMORY_DB=/var/lib/hcma-monitor/store/memoria.db` (read-only)
  - `HCMA_MONITOR_SOCK=/run/hcma/gobernanza.sock` (human actions)
  - `SupplementaryGroups=hcma-audit`

## Root setup steps (one-time)

```bash
# 1. Audit group
sudo groupadd --system hcma-audit

# 2. Add the dashboard user to the group
sudo usermod -aG hcma-audit <DASH_USER>

# 3. READ access to the monitor store (currently mode 0700, owned by UID 999)
sudo chgrp -R hcma-audit /var/lib/hcma-monitor
sudo chmod 750 /var/lib/hcma-monitor /var/lib/hcma-monitor/store
sudo chmod 640 /var/lib/hcma-monitor/store/memoria.db

# 4. Make the governance socket accessible to hcma-audit (the monitor changes its group when possible).
#    To ensure this without CAP_CHOWN, set the setgid bit on the monitor runtime directory:
sudo chgrp hcma-audit /run/hcma 2>/dev/null || true
sudo chmod 2750 /run/hcma 2>/dev/null || true

# 5. Reload and restart the monitor and dashboard
sudo systemctl daemon-reload
sudo systemctl restart hcma-monitor hcma-dashboard
```

## Governance socket (implemented)

The monitor listens on TWO sockets in the SAME single-writer event loop:

- `/run/hcma/monitor.sock` (agent): mode 0600, launcher only; accepts agent operations.
- `/run/hcma/gobernanza.sock` (human): group `hcma-audit`, mode 0660, with an **operation
  allowlist** (`revisar_incidente`, `parchear_incidente`, `rehabilitar_incidente`,
  `incidentes_activos`). Other operations are denied (fail-closed). The dashboard points here.

The dashboard does NOT write the store: it forwards the human workflow to the governance socket,
and the monitor applies the transitions. The agent socket remains restricted to the launcher.

## Firecracker mode (vsock): dashboard unaffected

In Firecracker vsock mode (`HCMA_VSOCK_UDS=/run/hcma/vsock.sock_5000`), the monitor also listens
on the per-port vsock UDS. It continues to create `/run/hcma/monitor.sock` for the runsc launcher
and host watchers. The **governance** socket (`/run/hcma/gobernanza.sock`) does NOT change. The dashboard continues
to use `gobernanza.sock` (`HCMA_MONITOR_SOCK=/run/hcma/gobernanza.sock` in
`hcma-dashboard.service`), keeping observability and the “Rehabilitate” button unaffected.

## Consolidated root setup

The root steps above are consolidated in two idempotent scripts:

- `architecture/setup/hcma-setup.sh` — full setup (UIDs, keys, deployment, systemd, firewall,
  hcma-audit group and store permissions).
- `architecture/firecracker/deploy.sh` — Firecracker migration (Firecracker, kernel, rootfs, auditd
  rules, systemd unit, hcma-audit group and store permissions).

## Verification without root in development

```bash
cd architecture/dashboard
HCMA_DASH_MEMORY_DB=../data/memoria.db \
HCMA_MONITOR_SOCK=/run/hcma/gobernanza.sock \
python3 app.py
# → http://localhost:8787
# GET  /api/incidentes             → active incidents + history (read-only)
# POST /api/incidentes/rehabilitar → forwards to monitor (or errors if no socket)
```

## Authentication and RBAC

The dashboard requires login for **every** API endpoint. The `/` page is served without
authentication; JavaScript displays the login through `/api/me`. Roles:

- `admin`: everything, including user administration.
- `usuario`: operational actions (rehabilitation, wiring, manifest).
- `visor`: read-only auditing; actions are denied by the backend (403) and buttons are hidden.

Security:

- PBKDF2-HMAC-SHA256 passwords (200,000 iterations) with a per-user salt.
- TOTP 2FA (RFC 6238, HMAC-SHA1), **required on first login**.
- In-memory sessions (HttpOnly, SameSite=Strict, Secure when using TLS); expiration is configured
  by `HCMA_DASH_SESSION_TTL` (default 12 hours).
- Per-user IP allowlist (`allowed_ips`, comma-separated IPs or CIDRs; empty allows all).
- TLS with a self-signed certificate (`hcma-dashboard.crt`/`.key`, generated with openssl at startup).

Environment variables:

- `HCMA_DASH_AUTH_DB` (default `auth.db`) — user database; do not commit it.
- `HCMA_DASH_ADMIN_PASSWORD` — initial admin password; if unset, one is generated and printed once.
- `HCMA_DASH_SESSION_TTL` — session lifetime in seconds (default 43200 = 12 hours).
- `HCMA_DASH_NO_TLS=1` — force plain HTTP for development/testing only.

Notes:

- An admin can reset a user's 2FA access through a **single-display QR code** in the console.
- Forgotten admin password: `sudo -u <DASH_USER> python3 architecture/dashboard/setup_admin.py --force`
  regenerates a first-login password (leaves the account with `must_change_password=1` and 2FA off).
- The IP comes from `client_address` without trusting the spoofable `X-Forwarded-For`; behind a
  proxy, the allowlist sees the proxy IP.
- A self-signed certificate causes an expected browser warning. Replace
  `hcma-dashboard.crt`/`.key` with a real certificate to remove it.
- CSRF is mitigated by SameSite=Strict and an HttpOnly cookie as a baseline; add a CSRF token for
  further hardening.
