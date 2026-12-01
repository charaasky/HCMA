#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""lanzar.py — lanzador de la microVM Firecracker (boundary de hardware).

Reemplaza a `lanzador_agente.py` (runsc). Firecracker no tiene FD-pass: la comunicación
agente↔monitor pasa por virtio-vsock:

    agente (guest) ── vsock ──▶ firecracker ── uds (/run/hcma/vsock.sock) ──▶ monitor

Modelo vsock (ver firecracker/README.md "vsock transport"): el config aporta el UDS BASE
(`vsock.uds_path` = /run/hcma/vsock.sock); Firecracker mapea cada puerto del guest a un UDS
per-puerto `<base>_<puerto>` (ej. /run/hcma/vsock.sock_5000), y el MONITOR escucha en ese
per-puerto (`HCMA_VSOCK_UDS=/run/hcma/vsock.sock_5000`). El socket BASE lo bindea Firecracker
(host-initiated) y NO lo deslinkea al ser matado: por eso `_limpiar_uds_stale` lo borra antes de
arrancar. Este lanzador NO toca el per-puerto del monitor (fail-closed: el dueño del listener es
el monitor, y su bind/unlink muere con el proceso del monitor).

Este lanzador:
  1. verifica que `firecracker` y `config.json` existan (fail-closed),
  2. arranca `firecracker --config-file config.json` en foreground (systemd lo gestiona).

El framing (monitor_ipc), el session_id, el saludo y la gobernanza NO cambian.
"""
import json
import os
import subprocess
import sys

FIRECRACKER = os.environ.get("HCMA_FIRECRACKER", "/usr/bin/firecracker")
CONFIG = os.environ.get("HCMA_FIRECRACKER_CONFIG", "/var/lib/hcma-firecracker/config.json")
VSOCK_UDS = "/run/hcma/vsock.sock_5000"
API_SOCK = os.environ.get("HCMA_FIRECRACKER_API_SOCK", "/run/hcma-firecracker/api.sock")


def _limpiar_uds_stale(config_path):
    """Deslinkea el UDS del vsock de Firecracker si quedó de una corrida anterior.

    Firecracker binda el `vsock.uds_path` del config y NO lo deslinkea al ser matado (SIGTERM
    del containment / systemctl stop). El siguiente arranque falla con 'Address in use'
    (os error 98). Best-effort: si no se puede, firecracker falla con el error visible en el journal.
    """
    try:
        with open(config_path, encoding="utf-8") as f:
            cfg = json.load(f)
        uds = (cfg.get("vsock") or {}).get("uds_path")
        if uds and os.path.exists(uds):
            os.unlink(uds)
    except (OSError, ValueError):
        pass


def main():
    if not os.path.exists(FIRECRACKER):
        print(f"firecracker no encontrado en {FIRECRACKER}", file=sys.stderr)
        sys.exit(1)
    if not os.path.exists(CONFIG):
        print(f"config.json no encontrado en {CONFIG}", file=sys.stderr)
        sys.exit(1)
    _limpiar_uds_stale(CONFIG)
    print(f"firecracker arrancando con {CONFIG} (vsock → {VSOCK_UDS}, UDS creado por el monitor)")
    # Firecracker queda en foreground; systemd lo gestiona (Restart=no, fail-closed).
    r = subprocess.run([FIRECRACKER, "--api-sock", API_SOCK, "--config-file", CONFIG])
    sys.exit(r.returncode)


if __name__ == "__main__":
    main()
