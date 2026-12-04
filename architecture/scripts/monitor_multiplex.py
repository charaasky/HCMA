#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Multi-agent monitor event loop with a single SQLite writer.

Fable's review identified that serializing a full session until EOF allows an untrusted agent
to deny service. This loop multiplexes connections in the same process, thread, and SQLite
connection, executing one complete operation at a time.

P0 conditions: per-connection state belongs to Peer; no transaction remains open between
operations; the monitor assigns session identities; and nonblocking reads enforce deadlines,
frame limits, and connection limits. This module implements transport only. The facade retains
its single SQLite connection, and the loop never introduces a second writer.
"""
import os
import selectors
import struct
import socket
import sys
import time
import uuid

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
import monitor_ipc as IPC  # noqa: E402  (reuses strict framing)


class MultiplexError(ValueError):
    """Protocol or transport error (closes the peer, not the monitor)."""


class PeerClosed(Exception):
    """Normal peer disconnection (EOF or reset), not an escape attempt or framing violation.
    The event loop closes the session without recording an incident."""


# Governance socket allowlist: a second socket accepts human actions only. Agent operations
# such as registrar_tarea, tomar_tarea, resolver_tarea and pedir_egreso are denied (fail closed).
GOVERNANCE_OPS = {"revisar_incidente", "parchear_incidente", "rehabilitar_incidente",
                 "cuarentenar_incidente", "eliminar_incidente", "incidentes_activos",
                 # Multisignature fact deletion: propose → vote (N validators) → execute
                 "proponer_revocacion_hecho", "votar_revocacion_hecho",
                 "listar_revocaciones_hecho", "set_quorum_revocacion_hecho",
                 "restaurar_hecho", "eliminar_hecho",
                 # Validator public-key registration (P0 A5, real multisignature)
                 "registrar_pubkey_hecho", "listar_pubkeys_hecho",
                 # Tool lifecycle (tool_lifecycle.py): only a human approves
                 # installation/wiring; the agent may only use `solicitar_herramienta`.
                 "aprobar_instalacion_herramienta", "marcar_instalada_herramienta",
                 "escanear_instalar_herramienta",
                 "aprobar_cableado_herramienta", "rechazar_herramienta",
                 "listar_herramientas",
                 # Governed action (quorum for actions that degrade security)
                 "propose_governed_action", "vote_governed_action",
                 "listar_acciones_gobernadas",
                 # Memory: a human can persist a fact reported in chat (claim)
                 "escribir_hecho",
                 # Advisory LLM response cache (reuse instead of querying again)
                 "escribir_respuesta",
                 # Long-document ingestion: cortex chunks (mapped book)
                 "escribir_chunk",
                 # Human promotion of a claim to verified (A2, source promocion:humano)
                 "promote_claim",
                 # Explicit signal: create a skill candidate (author=modelo, unverified)
                 "crear_skill",
                 # Calculation router: deterministic result with lineage (source calculator)
                 "escribir_calculo",
                 # Advisory forecast signal (drift) — observed, not promotable
                 "escribir_forecast",
                 # Alias backfill/migration (P0.1/P0.3): alias:<surface> -> target and withdrawal
                 # of the superseded legacy namespace. Human action (confirmation), not the agent.
                 "create_alias", "retirar",
                 # Governed MCP catalog (mcp_catalog.py): only the HUMAN discovers/pins/revokes
                 # servers and tools; the agent does NOT administer the catalog (only pedir_egreso).
                 "descubrir_mcp_server", "pinear_mcp_server", "revocar_mcp_server",
                 "registrar_mcp_tool", "pinear_mcp_tool", "revocar_mcp_tool",
                 "marcar_deriva_mcp_tool", "listar_mcp",
                 # MCP ingestion (M2): signed manifest, only HUMAN, only governance
                 "ingestar_mcp"}


# (security review, CRITICAL) POSITIVE allowlist of the AGENT socket. Before, ONLY the
# governance socket was filtered; a peer on the agent socket (including the untrusted guest's
# vsock) dispatched ANY op: it could write a fact and promote it to verified with forged
# 'promocion:humano' provenance, register its own validator keys, set the quorum and execute
# the multisig deletion of governed facts, or rehabilitate other sessions' incidents. Each
# channel now has its own allowlist (symmetric gate in _despachar):
#   - governance (human)                -> GOVERNANCE_OPS
#   - agent vsock (untrusted guest)     -> AGENT_OPS  (no detection nor governance)
#   - regular socket (watchers+launcher) -> AGENT_OPS | WATCHER_OPS
AGENT_OPS = {
    "leer_clave", "propuesta_write", "estado",
    "pedir_autorizacion", "registrar_evidencia",
    "registrar_tarea", "tomar_tarea", "resolver_tarea", "fallar_tarea", "tareas_ready",
    "pedir_egreso", "solicitar_herramienta",
    # (H1 re-verificado) `consumir_autorizacion` was REMOVED: it let the agent burn arbitrary
    # nonces (DoS, quadratic cost in the append-only nonce log) without a signed authorization.
    # Consumption happens only inside the monitor (current_authorization + marcar_usada).
}

# Out-of-band DETECTION channel (host watchers: auditd/px/gvisor + launcher exit).
# These are not agent nor human ops; they arrive via the regular socket from the host TCB.
WATCHER_OPS = {
    "procesar_log_gvisor", "procesar_log_audit", "procesar_log_px", "reportar_exit_agente",
}


class Peer:
    """An agent connection: socket, receive buffer, and session identity.

    P0 condition #1: all session state lives here, not in the facade. The facade remains
    stateless with respect to sessions; session_id is passed per operation when required.
    """

    __slots__ = ("sock", "buffer", "session_id", "last_activity", "ops", "saludado",
                 "agent_id", "blocked", "governance", "es_vsock", "frame_started")

    def __init__(self, sock, session_id, governance=False):
        self.sock = sock
        self.buffer = b""            # bytes waiting to form a complete frame
        self.session_id = session_id
        self.last_activity = time.monotonic()
        self.ops = 0
        self.saludado = False        # True after processing the identity greeting (first frame)
        self.agent_id = None         # stable identity declared by the launcher (greeting) or channel
        self.blocked = False         # True if the agent has an open incident (it is not served)
        self.governance = governance  # True if it is a GOVERNANCE socket connection (human)
        self.es_vsock = False        # True if the connection enters via the vsock socket (guest channel)
        self.frame_started = None    # monotonic() of the FIRST byte of the current frame (anti slow-drip)


# (finding 5) cap on frames dispatched per recv: a recv with many frames does not hog the loop
# (fairness between peers).
MAX_FRAMES_PER_RECV = 64


def _extract_frame(peer):
    """Extract one complete peer frame. Return its dictionary, or None if incomplete. Raise MultiplexError for an invalid length, size limit or JSON payload."""
    if len(peer.buffer) < 4:
        return None
    (n,) = struct.unpack(">I", peer.buffer[:4])
    if n == 0 or n > IPC.MAX_FRAME_BYTES:
        raise MultiplexError(f"invalid frame length: {n}")
    if len(peer.buffer) < 4 + n:
        return None  # frame incompleto: esperar más bytes
    payload = peer.buffer[4:4 + n]
    peer.buffer = peer.buffer[4 + n:]  # consumir el frame
    try:
        import json
        obj = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError) as e:
        # RecursionError: deeply nested JSON (DoS of the monitor's parser).
        raise MultiplexError(f"invalid JSON payload: {e}")
    if not isinstance(obj, dict):
        # Regression (security review #1): valid JSON that is NOT an object (e.g. []) reached
        # op.get() in run() and crashed the whole monitor. A frame must always be an object.
        raise MultiplexError(f"payload JSON is not an object: {type(obj).__name__}")
    return obj


class LoopMultiagente:
    """Event loop: multiplexa N peers y ejecuta una op completa por vez (single-writer)."""

    def __init__(self, facade, listen_sock, gov_sock=None, max_conns=64, idle_timeout=120.0,
                 max_gob=8, vsock_sock=None, frame_deadline=10.0):
        self.facade = facade
        # Normalize: a single socket or a LIST of agent sockets. In vsock mode the monitor
        # listens on TWO agent sockets: the regular one (host watchers: kernel_observer/audit)
        # and the virtio-vsock UDS (Firecracker connects here when the guest uses vsock).
        if isinstance(listen_sock, (list, tuple)):
            self.lsocks = list(listen_sock)
        else:
            self.lsocks = [listen_sock]
        self.gov_sock = gov_sock
        # (#21) socket vsock (canal del guest Firecracker): identidad ESTABLE por canal, no por
        # saludo. El guest es no confiable y conecta SIEMPRE por acá; el bloqueo debe sobrevivir a
        # la reconexión aunque el guest no envíe saludo.
        self.vsock_sock = vsock_sock
        self.max_conns = max_conns
        self.max_gob = max_gob
        self.idle_timeout = idle_timeout
        # (finding 5) frame deadline: an incomplete frame with a 1 byte/min drip must not retain
        # the slot. The cap on frames per recv is MAX_FRAMES_PER_RECV (module constant).
        self.frame_deadline = frame_deadline
        self.sel = selectors.DefaultSelector()
        self.peers = {}          # sock -> Peer
        self.n_agentes = 0       # separate counters (#2): agents cannot starve governance
        self.n_gob = 0
        self._seq = 0            # session counter (resets per process, see _new_session)
        self._boot_id = self._leer_boot_id()  # irrepetible entre reinicios (P0 Fable)
        self._instancia = uuid.uuid4().hex[:8]  # irrepetible entre RESTARTS (#3): boot_id es por SO
        for s in self.lsocks:
            s.setblocking(False)
            self.sel.register(s, selectors.EVENT_READ, data=("agente", s))
        if gov_sock is not None:
            gov_sock.setblocking(False)
            self.sel.register(gov_sock, selectors.EVENT_READ, data="gobernanza")

    @staticmethod
    def _leer_boot_id():
        """Read the kernel boot ID, using a deterministic fallback when unavailable. Boot ID plus counter prevents session identifiers from recurring across monitor restarts and inheriting old persisted session state."""
        try:
            with open("/proc/sys/kernel/random/boot_id", "r") as f:
                return f.read().strip()
        except OSError:
            import uuid
            return uuid.uuid4().hex  # degradación: al menos único por proceso

    def _new_session(self):
        self._seq += 1
        # boot-id (per OS boot) + instance (uuid per process) + monotonic counter.
        # (#3) boot_id does NOT change with a `systemctl restart` without reboot, so the counter
        # was reborn and repeated session_id; the per-process instance breaks that.
        inst = getattr(self, "_instancia", "") or ""
        return f"{self._boot_id[:8]}:{inst}:{self._seq}" if inst else f"{self._boot_id[:8]}:{self._seq}"

    def _aceptar(self, listen_sock, governance=False):
        conn, _ = listen_sock.accept()
        # (#2) SEPARATE limits: an agent saturating its cap must not leave the governance socket
        # unserved (through which the human rehabilitates incident_lifecycle / revokes facts).
        limit = self.max_gob if governance else self.max_conns
        occupied = self.n_gob if governance else self.n_agentes
        if occupied >= limit:
            try:
                IPC.send_frame(conn, {"ok": False, "detalle": "límite de conexiones alcanzado"})
            except Exception:
                pass
            conn.close()
            return
        conn.setblocking(False)
        # Governance uses fixed session_id 'humano' (not an agent session, no session is registered).
        session_id = "humano" if governance else self._new_session()
        peer = Peer(conn, session_id, governance=governance)
        if not governance and self.vsock_sock is not None and listen_sock is self.vsock_sock:
            # (#21) the vsock channel IS the agent: fixed identity "vsock" set by the MONITOR (the
            # guest cannot rewrite it). An incident with agent_id="vsock" blocks ALL future
            # reconnections through this channel, with or without a greeting.
            peer.es_vsock = True
            peer.agent_id = "vsock"
            # block by CHANNEL: if there is already an open incident for "vsock", block NOW, without
            # depending on a greeting the guest (untrusted) can omit or forge.
            m = self._memory()
            if m is not None:
                try:
                    import incident_lifecycle as INC
                    if INC.agent_blocked(m, agent_id="vsock"):
                        peer.blocked = True
                except Exception:
                    pass
        self.peers[conn] = peer
        if governance:
            self.n_gob += 1
        else:
            self.n_agentes += 1
        self.sel.register(conn, selectors.EVENT_READ, data=peer)
        if not governance:
            self._open_session(peer)

    @staticmethod
    def _leer(peer):
        """Read available data without blocking and return complete frames."""
        frames = []
        try:
            fact = peer.sock.recv(65536)
        except (socket.timeout, BlockingIOError):
            return frames
        except OSError:
            raise PeerClosed("peer closed")
        if not fact:
            raise PeerClosed("EOF (peer closed)")
        if not peer.buffer:
            peer.frame_started = time.monotonic()  # first byte of the current frame
        peer.buffer += fact
        peer.last_activity = time.monotonic()
        # extract complete frames, capped (fairness: one recv does not hog the loop)
        n = 0
        while n < MAX_FRAMES_PER_RECV:
            frame = _extract_frame(peer)
            if frame is None:
                break
            frames.append(frame)
            n += 1
        if not peer.buffer:
            peer.frame_started = None  # frame completo consumido
        return frames

    def _conn_sqlite(self):
        """Return the facade's SQLite connection, or None when not applicable."""
        mem = getattr(self.facade, "memory", None)
        if mem is None:
            return None
        return getattr(mem, "conn", None)

    def _despachar(self, peer, op):
        """Execute ONE facade operation and respond.

        P0 CONDITION #2 (multi-agent Fable): with a shared SQLite connection, NO transaction may
        remain open between ops — a ROLLBACK by the next op would discard uncommitted writes of the
        previous op. Here we check `in_transaction` BEFORE and AFTER each op:
          - BEFORE: if a transaction is already open => bug, deny (fail-closed).
          - AFTER: if the op left a transaction open => roll back and deny (do not carry state).

        P0 CONDITION #3: the session_id is injected by the event loop from the Peer (NEVER from the
        agent frame). The agent cannot declare its own session.
        """
        # (finding 4) re-check the identity block on EVERY op, not only at greeting: if an incident
        # is registered AFTER the greeting (via another channel), the peer becomes blocked without
        # waiting to reconnect. Also covers reconnect-without-greeting via session_id.
        if not getattr(peer, "governance", False):
            m = self._memory()
            if m is not None:
                try:
                    import incident_lifecycle as INC
                    if INC.agent_blocked(m, session_id=peer.session_id,
                                        agent_id=getattr(peer, "agent_id", None)):
                        peer.blocked = True
                except Exception:
                    pass
        if getattr(peer, "blocked", False):
            # fail-closed: an agent with an open incident does NOT receive service.
            try:
                IPC.send_frame(peer.sock, {"ok": False, "bloqueado": True,
                                             "detalle": "agente bloqueado por incidente de escape abierto"})
            except (OSError, IPC.FrameError):
                pass
            return
        # SYMMETRIC allowlist (security review): each channel only invokes its own ops. Before ONLY
        # governance was filtered; the agent socket dispatched ANY op (see AGENT_OPS).
        tipo = op.get("tipo")
        # (fresh Fable review, H7) a non-string type (list/object) caused TypeError in the
        # `in allowed` and closed the peer without a response. Deny cleanly.
        if not isinstance(tipo, str):
            try:
                IPC.send_frame(peer.sock, {"ok": False, "denegado": True,
                                             "detalle": "operation type is not a string"})
            except (OSError, IPC.FrameError):
                pass
            return
        if getattr(peer, "governance", False):
            allowed = GOVERNANCE_OPS
            canal = "gobernanza"
            detail = "governance socket only accepts human ops"
        elif getattr(peer, "es_vsock", False):
            allowed = AGENT_OPS
            canal = "vsock"
            detail = "agent socket (vsock) only accepts agent ops"
        elif getattr(peer, "saludado", False):
            # (H2) AGENT connection already greeted (legacy gVisor: the launcher greeted and handed
            # over the FD): ONLY agent ops. An agent must not be able to send detection ops
            # (procesar_log_*/reportar_exit) to block the "vsock" channel or another agent.
            allowed = AGENT_OPS
            canal = "agente"
            detail = "agent socket (greeted) only accepts agent ops"
        else:
            # (H1 re-verificado) host watchers ONLY. A client that never greets must NOT get
            # AGENT_OPS: agent ops require the saludo_sesion greeting (the launcher greets before
            # handing the FD). WATCHER_OPS remain here for the trusted host watchers (detection).
            allowed = WATCHER_OPS
            canal = "watcher"
            detail = "agent socket: only detection ops until greeted"
        if tipo not in allowed:
            try:
                IPC.send_frame(peer.sock, {"ok": False, "denegado": True, "detalle": detail})
            except (OSError, IPC.FrameError):
                pass
            return
        conn = self._conn_sqlite()
        # P0 #2 before dispatch: no prior operation may leave a transaction open.
        if conn is not None and conn.in_transaction:
            IPC.send_frame(peer.sock, {"ok": False,
                                        "detalle": "monitor: transacción SQLite abierta ANTES "
                                                   "de op (P0 #2, fail-closed)"})
            return

        result = self.facade.request(op, session_id=peer.session_id, canal=canal)

        # P0 #2 after dispatch: the operation must not leave a transaction open.
        if conn is not None and conn.in_transaction:
            try:
                conn.rollback()
            except Exception:
                pass
            result = {"ok": False,
                         "detalle": "monitor: transacción SQLite abierta DESPUÉS de op "
                                    "(P0 #2, fail-closed; revertida)"}

        IPC.send_frame(peer.sock, result)
        peer.ops += 1

    def _memory(self):
        """Return the facade's governed memory, or None when not applicable."""
        return getattr(self.facade, "memory", None)

    def _open_session(self, peer):
        """Open a session record on connection acceptance to attribute session_id."""
        m = self._memory()
        if m is None:
            return
        try:
            import sessions as S
            S.open_session(m, peer.session_id)
        except Exception as e:
            # Do not fail accept when registration fails; the write already logs its own failure.
            try:
                m.log_op("sesion.abrir.rechazo", key=peer.session_id,
                         session_id=peer.session_id, payload={"razon": str(e)})
            except Exception:
                pass

    def _saludar(self, peer, frame):
        """Process the launcher's initial identity frame and complete the session identity.

        The greeting is fire-and-forget. An extra response would disrupt the
        agent's request/response pairing on the handed-off socket.
        """
        peer.saludado = True
        # (#21) the identity by CHANNEL is authoritative: on vsock the monitor set peer.agent_id="vsock"
        # at accept and the guest (untrusted) CANNOT rewrite it. On the regular socket the greeting
        # is sent by the HOST launcher (trusted) and does set the agent_id.
        if not getattr(peer, "es_vsock", False):
            peer.agent_id = frame.get("agent_id")
        agent_id = peer.agent_id
        m = self._memory()
        model = frame.get("modelo")
        lanzamiento = frame.get("lanzamiento")
        if m is not None:
            try:
                import sessions as S
                S.identificar(m, peer.session_id, agent_id=agent_id, model=model,
                              lanzamiento=lanzamiento)
                m.log_op("sesion.saludo", key=peer.session_id, session_id=peer.session_id,
                         payload={"agent_id": agent_id, "modelo": model,
                                  "lanzamiento": lanzamiento})
                # Deny service at greeting if the stable agent identity has an open incident;
                # this block survives reconnection.
                import incident_lifecycle as INC
                if agent_id and INC.agent_blocked(m, agent_id=agent_id):
                    peer.blocked = True
                    m.log_op("sesion.saludo.bloqueado", key=peer.session_id,
                             session_id=peer.session_id,
                             payload={"agent_id": agent_id, "razon": "incidente_abierto"})
            except Exception:
                pass

    def _register_incident_escape(self, peer, escape_mode, detail):
        """Record and block an escape incident, such as an invalid frame. The governed memory retains the incident and agent session; only a human can patch and rehabilitate the agent."""
        m = self._memory()
        if m is None:
            return
        try:
            import uuid
            import incident_lifecycle as INC
            iid = uuid.uuid4().hex[:16]
            INC.register(m, iid, escape_mode, "transporte", peer.session_id,
                          evidence={"detalle": detail}, agent_id=peer.agent_id,
                          problema="intento de romper el protocolo IPC (frame inválido)",
                          detail=detail, comando=detail)
            INC.block(m, iid, peer.session_id, reason="escape detectado (transporte)")
            INC.quarantine(m, iid, peer.session_id, reason="aislamiento total tras bloqueo")
        except Exception:
            pass

    def _close_session(self, peer):
        """Close the session and RECLAIM its en_curso tasks on socket death (Fable step 4).
        GOVERNANCE connections have neither session nor task_pool: there is nothing to reclaim."""
        if getattr(peer, "governance", False):
            return
        m = self._memory()
        if m is None:
            return
        try:
            import sessions as S
            S.close_session(m, peer.session_id, reason="socket_cerrado")
        except Exception:
            pass
        try:
            import task_pool as T
            T.release_session(m, peer.session_id, reason="desconexion")
        except Exception:
            pass

    def _close(self, peer):
        self._close_session(peer)
        try:
            self.sel.unregister(peer.sock)
        except Exception:
            pass
        self.peers.pop(peer.sock, None)
        if getattr(peer, "governance", False):
            self.n_gob = max(0, self.n_gob - 1)
        else:
            self.n_agentes = max(0, self.n_agentes - 1)
        try:
            peer.sock.close()
        except OSError:
            pass

    def run(self):
        """Accept connections, read peer frames and dispatch operations until shutdown."""
        while True:
            events = self.sel.select(timeout=1.0)
            ahora = time.monotonic()
            for key, mask in events:
                if isinstance(key.data, tuple) and key.data[0] == "agente":
                    # Agent listening socket (regular or vsock).
                    try:
                        self._aceptar(key.data[1], governance=False)
                    except OSError:
                        continue
                    continue
                if key.data == "gobernanza":
                    # Human governance listening socket.
                    try:
                        self._aceptar(self.gov_sock, governance=True)
                    except OSError:
                        continue
                    continue
                peer = key.data
                try:
                    frames = LoopMultiagente._leer(peer)
                except PeerClosed:
                    # Normal EOF/reset is not an escape attempt. Close the session and reclaim tasks
                    # without recording an incident.
                    self._close(peer)
                    continue
                except MultiplexError as e:
                    # An invalid frame is an attempt to break the protocol (escape vector).
                    self._register_incident_escape(peer, "frame_invalido", str(e))
                    self._close(peer)
                    continue
                for op in frames:
                    # Identity greeting is allowed only as the first frame, written by the launcher
                    # before starting the agent. A late greeting is rejected as an unknown op.
                    if op.get("tipo") == "saludo_sesion" and not peer.saludado and peer.ops == 0:
                        try:
                            self._saludar(peer, op)
                        except Exception:
                            self._close(peer)
                            break
                        continue
                    try:
                        self._despachar(peer, op)
                    except Exception:
                        # transport/protocol OR unexpected exception: close ONLY this peer, never
                        # the loop (regression #1: a non-dict op could reach op.get() outside the try
                        # and crash the whole monitor with a single frame).
                        self._close(peer)
                        break
            # purge idle peers (idle_timeout) — a stalled agent does not retain the monitor.
            # (finding 5) additionally, a slow-drip incomplete frame does not retain the slot: if it
            # takes longer than frame_deadline without completing, close it (deadline per frame).
            for sock, peer in list(self.peers.items()):
                if ahora - peer.last_activity > self.idle_timeout:
                    self._close(peer)
                elif peer.buffer and peer.frame_started is not None                         and ahora - peer.frame_started > self.frame_deadline:
                    self._close(peer)


def servir(facade, listen_sock, gov_sock=None, max_conns=64, idle_timeout=120.0,
           vsock_sock=None):
    """Entry point: runs the multi-agent event loop (agent + governance) until shutdown.

    `gov_sock` is the GOVERNANCE socket (optional): it only accepts the human operations of
    incident_lifecycle (GOVERNANCE_OPS allowlist). `vsock_sock` is the virtio-vsock socket (optional):
    peers entering through it receive the stable channel identity "vsock" (#21). Runs on the
    SAME thread/selector: there is never a second SQLite writer."""
    loop = LoopMultiagente(facade, listen_sock, gov_sock=gov_sock,
                           max_conns=max_conns, idle_timeout=idle_timeout,
                           vsock_sock=vsock_sock)
    loop.run()
