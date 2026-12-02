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
                 "restaurar_hecho",
                 # Validator public-key registration (P0 A5, real multisignature)
                 "registrar_pubkey_hecho", "listar_pubkeys_hecho",
                 # Tool lifecycle (tool_lifecycle.py): only a human approves
                 # installation/wiring; the agent may only use `solicitar_herramienta`.
                 "aprobar_instalacion_herramienta", "marcar_instalada_herramienta",
                 "escanear_instalar_herramienta",
                 "aprobar_cableado_herramienta", "rechazar_herramienta",
                 "listar_herramientas",
                 # Governed action (quorum for actions that degrade security)
                 "proponer_accion_gobernada", "votar_accion_gobernada",
                 "listar_acciones_gobernadas",
                 # Memory: a human can persist a fact reported in chat (claim)
                 "escribir_hecho",
                 # Advisory LLM response cache (reuse instead of querying again)
                 "escribir_respuesta",
                 # Long-document ingestion: cortex chunks (mapped book)
                 "escribir_chunk",
                 # Human promotion of a claim to verified (A2, source promocion:humano)
                 "promover_claim",
                 # Explicit signal: create a skill candidate (author=modelo, unverified)
                 "crear_skill",
                 # Calculation router: deterministic result with lineage (source calculadora)
                 "escribir_calculo",
                 # Alias backfill/migration (P0.1/P0.3): alias:<surface> -> target and withdrawal
                 # of the superseded legacy namespace. Human confirmation, not agent action.
                 "crear_alias", "retirar"}


class Peer:
    """An agent connection: socket, receive buffer, and session identity.

    P0 condition #1: all session state lives here, not in the facade. The facade remains
    stateless with respect to sessions; session_id is passed per operation when required.
    """

    __slots__ = ("sock", "buffer", "session_id", "last_activity", "ops", "saludado",
                 "agent_id", "blocked", "governance")

    def __init__(self, sock, session_id, governance=False):
        self.sock = sock
        self.buffer = b""            # bytes waiting to form a complete frame
        self.session_id = session_id
        self.last_activity = time.monotonic()
        self.ops = 0
        self.saludado = False        # True after processing the identity greeting (first frame)
        self.agent_id = None         # stable identity declared by the launcher (greeting)
        self.blocked = False       # True if the agent has an open incident and cannot be served
        self.governance = governance  # True for a human governance-socket connection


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
        return json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError) as e:
        # RecursionError indicates deeply nested JSON that could exhaust the parser.
        raise MultiplexError(f"invalid JSON payload: {e}")


class LoopMultiagente:
    """Event loop: multiplexa N peers y ejecuta una op completa por vez (single-writer)."""

    def __init__(self, facade, listen_sock, gov_sock=None, max_conns=64, idle_timeout=120.0):
        self.facade = facade
        # Accept one socket or a list. In vsock mode the monitor listens on the regular agent
        # socket for host watchers and the virtio-vsock UDS for Firecracker guests.
        if isinstance(listen_sock, (list, tuple)):
            self.lsocks = list(listen_sock)
        else:
            self.lsocks = [listen_sock]
        self.gov_sock = gov_sock
        self.max_conns = max_conns
        self.idle_timeout = idle_timeout
        self.sel = selectors.DefaultSelector()
        self.peers = {}          # sock -> Peer
        self._seq = 0            # contador de sesión (reinicia por proceso, ver _new_session)
        self._boot_id = self._leer_boot_id()  # irrepetible entre reinicios (P0 Fable)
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
        # Boot ID plus monotonic process counter makes sessions unique across restarts.
        return f"{self._boot_id[:8]}:{self._seq}"

    def _aceptar(self, listen_sock, governance=False):
        conn, _ = listen_sock.accept()
        if len(self.peers) >= self.max_conns:
            # Connection limit (P0 #4): reject and close with an error frame.
            try:
                IPC.send_frame(conn, {"ok": False, "detalle": "límite de conexiones alcanzado"})
            except Exception:
                pass
            conn.close()
            return
        conn.setblocking(False)
        # Governance uses fixed session_id 'humano'; it is not a registered agent session.
        session_id = "humano" if governance else self._new_session()
        peer = Peer(conn, session_id, governance=governance)
        self.peers[conn] = peer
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
        peer.buffer += fact
        peer.last_activity = time.monotonic()
        # Extract all complete frames currently in the buffer.
        while True:
            frame = _extract_frame(peer)
            if frame is None:
                break
            frames.append(frame)
        return frames

    def _conn_sqlite(self):
        """Return the facade's SQLite connection, or None when not applicable."""
        mem = getattr(self.facade, "memory", None)
        if mem is None:
            return None
        return getattr(mem, "conn", None)

    def _despachar(self, peer, op):
        """Execute one facade operation and respond. Check in_transaction before and after each operation: deny if a previous transaction is open, and roll back and deny if the operation leaves one open. The loop injects session_id from Peer, never from the agent frame."""
        if getattr(peer, "blocked", False):
            # Fail closed: do not serve an agent with an open incident.
            try:
                IPC.send_frame(peer.sock, {"ok": False, "bloqueado": True,
                                             "detalle": "agente bloqueado por incidente de escape abierto"})
            except (OSError, IPC.FrameError):
                pass
            return
        # Governance socket: human allowlisted operations only; no agent operations.
        if getattr(peer, "governance", False) and op.get("tipo") not in GOVERNANCE_OPS:
            try:
                IPC.send_frame(peer.sock, {"ok": False, "denegado": True,
                                             "detalle": "governance socket accepts human operations only"})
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

        result = self.facade.request(op, session_id=peer.session_id)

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
        agent_id = frame.get("agent_id")
        peer.agent_id = agent_id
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
        """Close a disconnected session and reclaim its en_curso tasks. Governance connections have neither sessions nor tasks to reclaim."""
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
                        self._saludar(peer, op)
                        continue
                    try:
                        self._despachar(peer, op)
                    except (OSError, IPC.FrameError, MultiplexError):
                        self._close(peer)
                        break
            # Purge idle peers so a stalled agent cannot retain the monitor.
            for sock, peer in list(self.peers.items()):
                if ahora - peer.last_activity > self.idle_timeout:
                    self._close(peer)


def servir(facade, listen_sock, gov_sock=None, max_conns=64, idle_timeout=120.0):
    """Run the multi-agent event loop until shutdown. The optional governance socket accepts only human operations in GOVERNANCE_OPS. Both sockets share one thread and selector; there is never a second SQLite writer."""
    loop = LoopMultiagente(facade, listen_sock, gov_sock=gov_sock,
                           max_conns=max_conns, idle_timeout=idle_timeout)
    loop.run()
