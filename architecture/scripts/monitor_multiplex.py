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
<<<<<<< HEAD
                 "restaurar_hecho",
                 # Validator public-key registration (P0 A5, real multisignature)
                 "registrar_pubkey_hecho", "listar_pubkeys_hecho",
                 # Tool lifecycle (tool_lifecycle.py): only a human approves
                 # installation/wiring; the agent may only use `solicitar_herramienta`.
=======
                 "restaurar_hecho", "eliminar_hecho",
                 # registro de claves públicas de validadores (P0 A5, multi-firma real)
                 "registrar_pubkey_hecho", "listar_pubkeys_hecho",
                 # ciclo de vida de tool_lifecycle (tool_lifecycle.py): solo el HUMANO aprueba
                 # instalación/cableado; el agente solo puede `solicitar_herramienta`.
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
<<<<<<< HEAD
                 # Calculation router: deterministic result with lineage (source calculadora)
                 "escribir_calculo",
                 # Alias backfill/migration (P0.1/P0.3): alias:<surface> -> target and withdrawal
                 # of the superseded legacy namespace. Human confirmation, not agent action.
                 "crear_alias", "retirar"}
=======
                 # router de cálculo: resultado determinista con lineage (fuente calculator)
                 "escribir_calculo",
                 # señal advisory de forecast (drift) — observed, no promovible
                 "escribir_forecast",
                 # backfill/migración de alias (P0.1/P0.3): arista alias:<surface> -> target y retiro
                 # del namespace legacy superseded. Acción humana (confirmación), no del agente.
                 "crear_alias", "retirar",
                 # catálogo MCP gobernado (mcp_catalog.py): solo el HUMANO descubre/pinea/revoca
                 # servers y tools; el agente NO administra el catálogo (solo pedir_egreso).
                 "descubrir_mcp_server", "pinear_mcp_server", "revocar_mcp_server",
                 "registrar_mcp_tool", "pinear_mcp_tool", "revocar_mcp_tool",
                 "marcar_deriva_mcp_tool", "listar_mcp",
                 # ingesta MCP (M2): manifiesto firmado, solo HUMANO, solo gobernanza
                 "ingestar_mcp"}


# (revision de seguridad, CRITICO) allowlist POSITIVA del socket de AGENTE. Antes SOLO se filtraba
# el socket de gobernanza; un peer del socket de agente (incluido el vsock del guest no confiable)
# despachaba CUALQUIER op: podia escribir un hecho y promoverlo a verified con procedencia
# 'promocion:humano' forjada, registrar sus propias claves de validador, fijar el quorum y ejecutar
# el borrado multi-firma de hechos gobernados, o rehabilitar incidentes de otras sesiones. Cada
# canal tiene ahora su allowlist (gate simetrico en _despachar):
#   - gobernanza (humano)             -> GOBERNANZA_OPS
#   - agente vsock (guest no conf.)   -> AGENTE_OPS  (sin deteccion ni gobernanza)
#   - socket regular (watchers+launcher) -> AGENTE_OPS | WATCHER_OPS
AGENTE_OPS = {
    "leer_clave", "propuesta_write", "estado",
    "pedir_autorizacion", "consumir_autorizacion", "registrar_evidencia",
    "registrar_tarea", "tomar_tarea", "resolver_tarea", "fallar_tarea", "tareas_ready",
    "pedir_egreso", "solicitar_herramienta",
}

# Canal de DETECCION fuera de banda (watchers del host: auditd/px/gvisor + exit del launcher).
# No son ops del agente ni del humano; llegan por el socket regular desde el TCB del host.
WATCHER_OPS = {
    "procesar_log_gvisor", "procesar_log_audit", "procesar_log_px", "reportar_exit_agente",
}
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d


class Peer:
    """An agent connection: socket, receive buffer, and session identity.

    P0 condition #1: all session state lives here, not in the facade. The facade remains
    stateless with respect to sessions; session_id is passed per operation when required.
    """

    __slots__ = ("sock", "buffer", "session_id", "last_activity", "ops", "saludado",
<<<<<<< HEAD
                 "agent_id", "blocked", "governance")
=======
                 "agent_id", "bloqueado", "gobernanza", "es_vsock", "frame_started")
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d

    def __init__(self, sock, session_id, governance=False):
        self.sock = sock
        self.buffer = b""            # bytes waiting to form a complete frame
        self.session_id = session_id
        self.last_activity = time.monotonic()
        self.ops = 0
<<<<<<< HEAD
        self.saludado = False        # True after processing the identity greeting (first frame)
        self.agent_id = None         # stable identity declared by the launcher (greeting)
        self.blocked = False       # True if the agent has an open incident and cannot be served
        self.governance = governance  # True for a human governance-socket connection
=======
        self.saludado = False        # True tras procesar el saludo de identidad (primer frame)
        self.agent_id = None         # identidad estable declarada por el lanzador (saludo) o el canal
        self.bloqueado = False       # True si el agente tiene un incidente abierto (no se le sirve)
        self.gobernanza = gobernanza  # True si es una conexión del socket de GOBERNANZA (humano)
        self.es_vsock = False        # True si la conexión entra por el socket vsock (canal del guest)
        self.frame_started = None    # monotonic() del PRIMER byte del frame en curso (anti slow-drip)


# (hallazgo 5) tope de frames despachados por recv: un recv con muchos frames no acapara el loop
# (equidad entre peers).
MAX_FRAMES_POR_RECV = 64
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d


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
<<<<<<< HEAD
        # RecursionError indicates deeply nested JSON that could exhaust the parser.
        raise MultiplexError(f"invalid JSON payload: {e}")
=======
        # RecursionError: JSON profundamente anidado (DoS del parser del monitor).
        raise MultiplexError(f"payload no JSON válido: {e}")
    if not isinstance(obj, dict):
        # Regresión (revisión de seguridad #1): un JSON válido pero NO objeto (p.ej. []) llegaba a
        # op.get() en run() y tiraba el monitor entero. Un frame siempre debe ser un objeto.
        raise MultiplexError(f"payload JSON no es un objeto: {type(obj).__name__}")
    return obj
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d


class LoopMultiagente:
    """Event loop: multiplexa N peers y ejecuta una op completa por vez (single-writer)."""

<<<<<<< HEAD
    def __init__(self, facade, listen_sock, gov_sock=None, max_conns=64, idle_timeout=120.0):
        self.facade = facade
        # Accept one socket or a list. In vsock mode the monitor listens on the regular agent
        # socket for host watchers and the virtio-vsock UDS for Firecracker guests.
=======
    def __init__(self, fachada, listen_sock, gov_sock=None, max_conns=64, idle_timeout=120.0,
                 max_gob=8, vsock_sock=None, frame_deadline=10.0):
        self.fachada = fachada
        # Normalizar: un socket solo o una LISTA de sockets de agente. En modo vsock el monitor
        # escucha en DOS sockets de agente: el regular (watchers host: kernel_observer/audit)
        # y el UDS del virtio-vsock (Firecracker conecta acá cuando el guest usa vsock).
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
        # (hallazgo 5) deadline de frame: un frame incompleto con goteo de 1 byte/min no retiene
        # el slot. El tope de frames por recv es MAX_FRAMES_POR_RECV (constante de módulo).
        self.frame_deadline = frame_deadline
        self.sel = selectors.DefaultSelector()
        self.peers = {}          # sock -> Peer
<<<<<<< HEAD
        self._seq = 0            # contador de sesión (reinicia por proceso, ver _new_session)
=======
        self.n_agentes = 0       # contadores SEPARADOS (#2): los agentes no pueden ahogar gobernanza
        self.n_gob = 0
        self._seq = 0            # contador de sesión (reinicia por proceso, ver _nueva_sesion)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
<<<<<<< HEAD
        # Boot ID plus monotonic process counter makes sessions unique across restarts.
        return f"{self._boot_id[:8]}:{self._seq}"
=======
        # boot-id (por arranque del SO) + instancia (uuid por proceso) + contador monótono.
        # (#3) boot_id NO cambia con un `systemctl restart` sin reboot, así que el contador renacía
        # y repetía session_id; la instancia por proceso lo rompe.
        inst = getattr(self, "_instancia", "") or ""
        return f"{self._boot_id[:8]}:{inst}:{self._seq}" if inst else f"{self._boot_id[:8]}:{self._seq}"
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d

    def _aceptar(self, listen_sock, governance=False):
        conn, _ = listen_sock.accept()
<<<<<<< HEAD
        if len(self.peers) >= self.max_conns:
            # Connection limit (P0 #4): reject and close with an error frame.
=======
        # (#2) límites SEPARADOS: un agente que satura su tope no debe dejar sin servicio al socket
        # de gobernanza (por donde el humano rehabilita incident_lifecycle / revoca hechos).
        limite = self.max_gob if gobernanza else self.max_conns
        ocupados = self.n_gob if gobernanza else self.n_agentes
        if ocupados >= limite:
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
            try:
                IPC.send_frame(conn, {"ok": False, "detalle": "límite de conexiones alcanzado"})
            except Exception:
                pass
            conn.close()
            return
        conn.setblocking(False)
<<<<<<< HEAD
        # Governance uses fixed session_id 'humano'; it is not a registered agent session.
        session_id = "humano" if governance else self._new_session()
        peer = Peer(conn, session_id, governance=governance)
=======
        # gobernanza: session_id fijo 'humano' (no es una sesión de agente, no se registra sesión).
        session_id = "humano" if gobernanza else self._nueva_sesion()
        peer = Peer(conn, session_id, gobernanza=gobernanza)
        if not gobernanza and self.vsock_sock is not None and listen_sock is self.vsock_sock:
            # (#21) el canal vsock ES el agente: identidad fija "vsock" fijada por el MONITOR (el
            # guest no la puede reescribir). Un incidente con agent_id="vsock" bloquea TODA
            # reconexión futura por este canal, con o sin saludo.
            peer.es_vsock = True
            peer.agent_id = "vsock"
            # bloqueo por CANAL: si ya hay un incidente abierto para "vsock", bloquear YA, sin
            # depender de un saludo que el guest (no confiable) puede omitir o forjar.
            m = self._memoria()
            if m is not None:
                try:
                    import incident_lifecycle as INC
                    if INC.agente_bloqueado(m, agent_id="vsock"):
                        peer.bloqueado = True
                except Exception:
                    pass
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        self.peers[conn] = peer
        if gobernanza:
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
<<<<<<< HEAD
            raise PeerClosed("peer closed")
        if not fact:
            raise PeerClosed("EOF (peer closed)")
        peer.buffer += fact
        peer.last_activity = time.monotonic()
        # Extract all complete frames currently in the buffer.
        while True:
            frame = _extract_frame(peer)
=======
            raise PeerClosed("peer cerró")
        if not dato:
            raise PeerClosed("EOF (peer cerró)")
        if not peer.buffer:
            peer.frame_started = time.monotonic()  # primer byte del frame en curso
        peer.buffer += dato
        peer.last_activity = time.monotonic()
        # extraer frames completos, con tope (equidad: un recv no acapara el loop)
        n = 0
        while n < MAX_FRAMES_POR_RECV:
            frame = _extraer_frame(peer)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
<<<<<<< HEAD
        """Execute one facade operation and respond. Check in_transaction before and after each operation: deny if a previous transaction is open, and roll back and deny if the operation leaves one open. The loop injects session_id from Peer, never from the agent frame."""
        if getattr(peer, "blocked", False):
            # Fail closed: do not serve an agent with an open incident.
=======
        """Ejecuta UNA op en la fachada y responde.

        CONDICIÓN P0 #2 (Fable multiagente): con conexión SQLite compartida, NINGUNA transacción
        puede quedar abierta entre ops — un ROLLBACK de la op siguiente se llevaría escrituras sin
        commit de la op anterior. Acá se verifica `in_transaction` ANTES y DESPUÉS de cada op:
          - ANTES: si ya hay transacción abierta => bug, denegar (fail-closed).
          - DESPUÉS: si la op dejó transacción abierta => revertir y denegar (no arrastrar estado).

        CONDICIÓN P0 #3: el session_id lo inyecta el event loop desde el Peer (NUNCA del frame
        del agente). El agente no puede declarar su propia sesión.
        """
        # (hallazgo 4) re-chequear el bloqueo por identidad en CADA op, no solo al saludo: si un
        # incidente se registra DESPUÉS del saludo (por otro canal), el peer queda bloqueado sin
        # esperar a reconectar. Cubre además el reconnect sin saludo vía session_id.
        if not getattr(peer, "gobernanza", False):
            m = self._memoria()
            if m is not None:
                try:
                    import incident_lifecycle as INC
                    if INC.agente_bloqueado(m, session_id=peer.session_id,
                                            agent_id=getattr(peer, "agent_id", None)):
                        peer.bloqueado = True
                except Exception:
                    pass
        if getattr(peer, "bloqueado", False):
            # fail-closed: un agente con incidente abierto NO recibe servicio.
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
            try:
                IPC.send_frame(peer.sock, {"ok": False, "bloqueado": True,
                                             "detalle": "agente bloqueado por incidente de escape abierto"})
            except (OSError, IPC.FrameError):
                pass
            return
<<<<<<< HEAD
        # Governance socket: human allowlisted operations only; no agent operations.
        if getattr(peer, "governance", False) and op.get("tipo") not in GOVERNANCE_OPS:
            try:
                IPC.send_frame(peer.sock, {"ok": False, "denegado": True,
                                             "detalle": "governance socket accepts human operations only"})
=======
        # Allowlist SIMETRICA (revision de seguridad): cada canal solo invoca sus ops. Antes SOLO
        # se filtraba la gobernanza; el socket de agente despachaba CUALQUIER op (ver AGENTE_OPS).
        tipo = op.get("tipo")
        # (revisión Fable fresca, H7) un tipo no-string (lista/objeto) hacía TypeError en el
        # `in permitidas` y cerraba el peer sin respuesta. Se deniega de forma limpia.
        if not isinstance(tipo, str):
            try:
                IPC.enviar_frame(peer.sock, {"ok": False, "denegado": True,
                                             "detalle": "tipo de operación no es string"})
            except (OSError, IPC.FrameError):
                pass
            return
        if getattr(peer, "gobernanza", False):
            permitidas = GOBERNANZA_OPS
            detalle = "socket de gobernanza solo acepta ops humanas"
        elif getattr(peer, "es_vsock", False):
            permitidas = AGENTE_OPS
            detalle = "socket del agente (vsock) solo acepta ops de agente"
        elif getattr(peer, "saludado", False):
            # (H2) conexión de AGENTE ya saludada (gVisor legacy: el launcher saludó y entregó el
            # FD): SOLO ops de agente. Un agente no debe poder enviar ops de detección
            # (procesar_log_*/reportar_exit) para bloquear el canal "vsock" u otro agente.
            permitidas = AGENTE_OPS
            detalle = "socket de agente (saludado) solo acepta ops de agente"
        else:
            # watchers del host + conexiones de control del launcher: sin saludo, sí detección.
            permitidas = AGENTE_OPS | WATCHER_OPS
            detalle = "socket de agente solo acepta ops de agente/deteccion"
        if tipo not in permitidas:
            try:
                IPC.enviar_frame(peer.sock, {"ok": False, "denegado": True, "detalle": detalle})
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
<<<<<<< HEAD
        agent_id = frame.get("agent_id")
        peer.agent_id = agent_id
        m = self._memory()
        model = frame.get("modelo")
=======
        # (#21) la identidad por CANAL es autoritativa: en vsock el monitor fijó peer.agent_id="vsock"
        # al aceptar y el guest (no confiable) NO la puede reescribir. En el socket regular el saludo
        # lo envía el lanzador HOST (confiable) y sí fija el agent_id.
        if not getattr(peer, "es_vsock", False):
            peer.agent_id = frame.get("agent_id")
        agent_id = peer.agent_id
        m = self._memoria()
        modelo = frame.get("modelo")
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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

<<<<<<< HEAD
    def _close_session(self, peer):
        """Close a disconnected session and reclaim its en_curso tasks. Governance connections have neither sessions nor tasks to reclaim."""
        if getattr(peer, "governance", False):
=======
    def _cerrar_sesion(self, peer):
        """Cierra la sesión y RECLAMA sus task_pool en_curso al ver morir el socket (Fable paso 4).
        Las conexiones de GOBERNANZA no tienen sesión ni task_pool: no hay nada que reclamar."""
        if getattr(peer, "gobernanza", False):
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
        if getattr(peer, "gobernanza", False):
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
<<<<<<< HEAD
                    # Normal EOF/reset is not an escape attempt. Close the session and reclaim tasks
                    # without recording an incident.
                    self._close(peer)
=======
                    # Fin NORMAL de conexión (EOF/reset): no es un intento de escape. Se cierra
                    # la sesión (reclamo de task_pool) sin registrar incidente.
                    self._cerrar(peer)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
                            self._cerrar(peer)
                            break
                        continue
                    try:
                        self._despachar(peer, op)
<<<<<<< HEAD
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
=======
                    except Exception:
                        # transporte/protocolo O excepción inesperada: cierra SOLO este peer, nunca
                        # el loop (regresión #1: un op no-dict podía llegar a op.get() fuera del try
                        # y tirar el monitor entero con un solo frame).
                        self._cerrar(peer)
                        break
            # purgar peers inactivos (idle_timeout) — un agente colgado no retiene el monitor.
            # (hallazgo 5) además, un frame incompleto con goteo lento no retiene el slot: si lleva
            # más de frame_deadline sin completarse, se cierra (deadline por frame).
            for sock, peer in list(self.peers.items()):
                if ahora - peer.last_activity > self.idle_timeout:
                    self._cerrar(peer)
                elif peer.buffer and peer.frame_started is not None                         and ahora - peer.frame_started > self.frame_deadline:
                    self._cerrar(peer)


def servir(fachada, listen_sock, gov_sock=None, max_conns=64, idle_timeout=120.0,
           vsock_sock=None):
    """Punto de entrada: corre el event loop multiagente (agente + gobernanza) hasta el cierre.

    `gov_sock` es el socket de GOBERNANZA (opcional): solo acepta las ops humanas de
    incident_lifecycle (allowlist GOBERNANZA_OPS). `vsock_sock` es el socket del virtio-vsock (opcional):
    los peers que entran por ahí reciben la identidad estable de canal "vsock" (#21). Corre en el
    MISMO hilo/selector: nunca hay un segundo escritor SQLite."""
    loop = LoopMultiagente(fachada, listen_sock, gov_sock=gov_sock,
                           max_conns=max_conns, idle_timeout=idle_timeout,
                           vsock_sock=vsock_sock)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
    loop.run()
