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


# Allowlist por canal: fuente única de verdad en monitor_channels (módulo sin dependencias) para
# que el transporte Y la fachada apliquen la MISMA política (defensa en profundidad, fail-closed).
from monitor_channels import (  # noqa: E402  (re-export para retrocompat de tests que leen MM.*_OPS)
    GOVERNANCE_OPS, AGENT_OPS, WATCHER_OPS,
)


def _peer_uid(conn):
    """UID del proceso que conectó (SO_PEERCRED), o None si no se puede determinar.

    Usado en el socket de gobernanza como segunda barrera (además del grupo 0660 hcma-gov): un
    proceso en el grupo correcto pero con UID no autorizado no puede gobernar (#220)."""
    try:
        SO_PEERCRED = 17  # linux/socket.h
        cred = conn.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", cred)
        return uid
    except Exception:
        return None


class Peer:
    """An agent connection: socket, receive buffer, and session identity.

    P0 condition #1: all session state lives here, not in the facade. The facade remains
    stateless with respect to sessions; session_id is passed per operation when required.
    """

    __slots__ = ("sock", "buffer", "session_id", "last_activity", "ops", "greeted",
                 "agent_id", "blocked", "governance", "is_vsock", "frame_started")

    @property
    def saludado(self):
        """Compatibility alias for the greeting state."""
        return self.greeted

    @saludado.setter
    def saludado(self, value):
        self.greeted = value

    @property
    def es_vsock(self):
        """Compatibility alias for the transport state."""
        return self.is_vsock

    @es_vsock.setter
    def es_vsock(self, value):
        self.is_vsock = value

    legacy_saludado = saludado
    legacy_es_vsock = es_vsock

    def __init__(self, sock, session_id, governance=False):
        self.sock = sock
        self.buffer = b""            # bytes waiting to form a complete frame
        self.session_id = session_id
        self.last_activity = time.monotonic()
        self.ops = 0
        self.greeted = False        # True after processing the identity greeting (first frame)
        self.agent_id = None         # stable identity declared by the launcher (greeting)
        self.blocked = False       # True if the agent has an open incident and cannot be served
        self.governance = governance  # True for a human governance-socket connection
        self.is_vsock = False
        self.frame_started = None


MAX_FRAMES_PER_RECV = 64
MAX_FRAMES_POR_RECV = MAX_FRAMES_PER_RECV  # Legacy public alias.
LEGACY_MAX_FRAMES_POR_RECV = MAX_FRAMES_POR_RECV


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
        # RecursionError: JSON profundamente anidado (DoS del parser del monitor).
        raise MultiplexError(f"invalid JSON payload: {e}") from e
    if not isinstance(obj, dict):
        # Regresión (revisión de seguridad #1): un JSON válido pero NO objeto (p.ej. []) llegaba a
        # op.get() en run() y tiraba el monitor entero. Un frame siempre debe ser un objeto.
        raise MultiplexError(f"JSON payload is not an object: {type(obj).__name__}")
    return obj


class MultiAgentLoop:
    """Event loop: multiplexa N peers y ejecuta una op completa por vez (single-writer)."""

    @property
    def _instancia(self):
        """Compatibility alias for the monitor instance identifier."""
        return self._instance_id

    @_instancia.setter
    def _instancia(self, value):
        self._instance_id = value

    @property
    def n_agentes(self):
        """Compatibility alias for the historical agent counter."""
        return self.agent_count

    @n_agentes.setter
    def n_agentes(self, value):
        self.agent_count = value

    legacy_n_agentes = n_agentes
    _legacy_instancia = _instancia

    def __init__(self, facade, listen_sock, gov_sock=None, max_conns=64, idle_timeout=120.0,
                 max_gob=8, vsock_sock=None, frame_deadline=10.0, gov_uids=None, watcher_uids=None):
        self.facade = facade
        # Normalizar: un socket solo o una LISTA de sockets de agente. En modo vsock el monitor
        # escucha en DOS sockets de agente: el regular (watchers host: kernel_observer/audit)
        # y el UDS del virtio-vsock (Firecracker conecta acá cuando el guest usa vsock).
        if isinstance(listen_sock, (list, tuple)):
            self.lsocks = list(listen_sock)
        else:
            self.lsocks = [listen_sock]
        self.gov_sock = gov_sock
        # (#220) UIDs autorizados para gobernanza vía SO_PEERCRED. None = sin validación (modo
        # in-process de tests / retrocompat); un set vacío = fail-closed (ningún par autorizado).
        self.gov_uids = gov_uids
        # (#225) UIDs autorizados para WATCHER_OPS vía SO_PEERCRED en el socket regular. None = sin
        # validación (solo tests unitarios in-process); un set vacío = fail-closed (ningún watcher).
        self.watcher_uids = watcher_uids
        # (#21) socket vsock (canal del guest Firecracker): identidad ESTABLE por canal, no por
        # saludo. El guest es no confiable y conecta SIEMPRE por acá; el bloqueo debe sobrevivir a
        # la reconexión aunque el guest no envíe saludo.
        self.vsock_sock = vsock_sock
        self.max_conns = max_conns
        self.max_gob = max_gob
        self.idle_timeout = idle_timeout
        # (hallazgo 5) deadline de frame: un frame incompleto con goteo de 1 byte/min no retiene
        # el slot. El tope de frames por recv es MAX_FRAMES_PER_RECV (constante de módulo).
        self.frame_deadline = frame_deadline
        self.sel = selectors.DefaultSelector()
        self.peers = {}          # sock -> Peer
        self.agent_count = 0       # contadores SEPARADOS (#2): los agentes no pueden ahogar gobernanza
        self.n_gob = 0
        self._seq = 0            # contador de sesión (reinicia por proceso, ver _nueva_sesion)
        self._boot_id = self._read_boot_id()  # irrepetible entre reinicios (P0 Fable)
        self._instance_id = uuid.uuid4().hex[:8]  # irrepetible entre RESTARTS (#3): boot_id es por SO
        for s in self.lsocks:
            s.setblocking(False)
            self.sel.register(s, selectors.EVENT_READ, data=("agente", s))
        if gov_sock is not None:
            gov_sock.setblocking(False)
            self.sel.register(gov_sock, selectors.EVENT_READ, data="gobernanza")

    @staticmethod
    def _read_boot_id():
        """Read the kernel boot ID, using a deterministic fallback when unavailable. Boot ID plus counter prevents session identifiers from recurring across monitor restarts and inheriting old persisted session state."""
        try:
            with open("/proc/sys/kernel/random/boot_id", "r") as f:
                return f.read().strip()
        except OSError:
            import uuid
            return uuid.uuid4().hex  # degradación: al menos único por proceso

    def _new_session(self):
        self._seq += 1
        # boot-id (por arranque del SO) + instancia (uuid por proceso) + contador monótono.
        # (#3) boot_id NO cambia con un `systemctl restart` sin reboot, así que el contador renacía
        # y repetía session_id; la instancia por proceso lo rompe.
        inst = getattr(self, "_instance_id", "") or ""
        return f"{self._boot_id[:8]}:{inst}:{self._seq}" if inst else f"{self._boot_id[:8]}:{self._seq}"

    def _accept(self, listen_sock, governance=False):
        conn, _ = listen_sock.accept()
        # (#220) gobernanza: SO_PEERCRED contra la lista explícita de UIDs autorizados (fail-closed).
        # Un lector de auditoría (grupo hcma-audit) que llegue a conectar NO puede gobernar.
        gov_uids = getattr(self, "gov_uids", None)
        if governance and gov_uids is not None:
            uid = _peer_uid(conn)
            if uid is None or uid not in gov_uids:
                try:
                    IPC.send_frame(conn, {"ok": False, "denegado": True,
                                          "detalle": "governance peer UID not authorized (SO_PEERCRED)"})
                except Exception:
                    pass
                conn.close()
                return
        # (#2) límites SEPARADOS: un agente que satura su tope no debe dejar sin servicio al socket
        # de gobernanza (por donde el humano rehabilita incident_lifecycle / revoca hechos).
        limite = self.max_gob if governance else self.max_conns
        ocupados = self.n_gob if governance else self.agent_count
        if ocupados >= limite:
            try:
                IPC.send_frame(conn, {"ok": False, "detalle": "connection limit reached"})
            except Exception:
                pass
            conn.close()
            return
        conn.setblocking(False)
        # gobernanza: session_id fijo 'humano' (no es una sesión de agente, no se registra sesión).
        session_id = "humano" if governance else self._new_session()
        peer = Peer(conn, session_id, governance=governance)
        if not governance and self.vsock_sock is not None and listen_sock is self.vsock_sock:
            # (#21) el canal vsock ES el agente: identidad fija "vsock" fijada por el MONITOR (el
            # guest no la puede reescribir). Un incidente con agent_id="vsock" bloquea TODA
            # reconexión futura por este canal, con o sin saludo.
            peer.is_vsock = True
            peer.agent_id = "vsock"
            # bloqueo por CANAL: si ya hay un incidente abierto para "vsock", bloquear YA, sin
            # depender de un saludo que el guest (no confiable) puede omitir o forjar.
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
            self.agent_count += 1
        self.sel.register(conn, selectors.EVENT_READ, data=peer)
        if not governance:
            self._open_session(peer)

    @staticmethod
    def _read(peer):
        """Read available data without blocking and return complete frames."""
        frames = []
        try:
            fact = peer.sock.recv(65536)
        except (socket.timeout, BlockingIOError):
            return frames
        except OSError as err:
            raise PeerClosed("peer closed") from err
        if not fact:
            raise PeerClosed("EOF (peer closed)")
        if not peer.buffer:
            peer.frame_started = time.monotonic()  # primer byte del frame en curso
        peer.buffer += fact
        peer.last_activity = time.monotonic()
        # extraer frames completos, con tope (equidad: un recv no acapara el loop)
        n = 0
        while n < MAX_FRAMES_PER_RECV:
            frame = _extract_frame(peer)
            if frame is None:
                break
            frames.append(frame)
            n += 1
        if not peer.buffer:
            peer.frame_started = None  # frame completo consumido
        elif frames:
            # (issue #165) si se extrajeron frames y queda resto en el buffer, ese resto es el
            # inicio del PRÓXIMO frame (tráfico pipelineado): reiniciar el reloj de frame_started.
            # Antes solo se reseteaba cuando el buffer quedaba vacío, y un cliente que siempre
            # dejaba un frame parcial era desconectado por frame_deadline pese a completar cada
            # frame al instante.
            peer.frame_started = time.monotonic()
        return frames

    def _conn_sqlite(self):
        """Return the facade's SQLite connection, or None when not applicable."""
        mem = getattr(self.facade, "memory", None)
        if mem is None:
            return None
        return getattr(mem, "conn", None)

    def _dispatch(self, peer, op):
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
        # esperar a reconectar.
        # (issue #225) SOLO para peers de AGENTE (is_vsock o saludado). Un watcher (sin saludo ni
        # vsock) NO se auto-bloquea: reporta incidentes de OTROS agentes, no el suyo.
        if (not getattr(peer, "governance", False)
                and (getattr(peer, "is_vsock", getattr(peer, "es_vsock", False))
                     or getattr(peer, "greeted", getattr(peer, "saludado", False)))):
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
            # fail-closed: un agente con incidente abierto NO recibe servicio.
            try:
                IPC.send_frame(peer.sock, {"ok": False, "bloqueado": True,
                                             "detalle": "agent blocked by an open escape incident"})
            except (OSError, IPC.FrameError):
                pass
            return
        # Allowlist SIMETRICA (revision de seguridad): cada canal solo invoca sus ops. Antes SOLO
        # se filtraba la gobernanza; el socket de agente despachaba CUALQUIER op (ver AGENT_OPS).
        kind = op.get("operation_type", op.get("tipo"))
        if "operation_type" in op and "tipo" in op and op["operation_type"] != op["tipo"]:
            kind = None
        # (revisión Fable fresca, H7) un tipo no-string (lista/objeto) hacía TypeError en el
        # `in permitidas` y cerraba el peer sin respuesta. Se deniega de forma limpia.
        if not isinstance(kind, str):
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
        elif getattr(peer, "is_vsock", getattr(peer, "es_vsock", False)):
            allowed = AGENT_OPS
            canal = "vsock"
            detail = "agent socket (vsock) only accepts agent ops"
        elif getattr(peer, "greeted", getattr(peer, "saludado", False)):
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
            # (issue #225) los WATCHER_OPS del socket regular solo se aceptan de un par de CONFIANZA
            # (SO_PEERCRED contra watcher_uids). None = sin validación (solo tests in-process); el
            # daemon pasa un set explícito y falla cerrado si el UID del par no está autorizado.
            watcher_uids = getattr(self, "watcher_uids", None)
            if watcher_uids is not None:
                uid = _peer_uid(peer.sock)
                if uid is None or uid not in watcher_uids:
                    try:
                        IPC.send_frame(peer.sock, {"ok": False, "denegado": True,
                                                   "detalle": "watcher peer UID not authorized"})
                    except (OSError, IPC.FrameError):
                        pass
                    return
            allowed = WATCHER_OPS
            canal = "watcher"
            detail = "agent socket: only detection ops until greeted"
        if kind not in allowed:
            try:
                IPC.send_frame(peer.sock, {"ok": False, "denegado": True, "detalle": detail})
            except (OSError, IPC.FrameError):
                pass
            return
        conn = self._conn_sqlite()
        # P0 #2 before dispatch: no prior operation may leave a transaction open.
        if conn is not None and conn.in_transaction:
            IPC.send_frame(peer.sock, {"ok": False,
                                        "detalle": "monitor: SQLite transaction open BEFORE "
                                                   "operation (P0 #2, fail-closed)"})
            return

        result = self.facade.request(op, session_id=peer.session_id, canal=canal)

        # P0 #2 after dispatch: the operation must not leave a transaction open.
        if conn is not None and conn.in_transaction:
            try:
                conn.rollback()
            except Exception:
                pass
            result = {"ok": False,
                         "detalle": "monitor: SQLite transaction open AFTER operation "
                                    "(P0 #2, fail-closed; rolled back)"}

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

    def _greet(self, peer, frame):
        """Process the launcher's initial identity frame and complete the session identity.

        The greeting is fire-and-forget. An extra response would disrupt the
        agent's request/response pairing on the handed-off socket.
        """
        peer.greeted = True
        # (#21) la identidad por CANAL es autoritativa: en vsock el monitor fijó peer.agent_id="vsock"
        # al aceptar y el guest (no confiable) NO la puede reescribir. En el socket regular el saludo
        # lo envía el lanzador HOST (confiable) y sí fija el agent_id.
        if not getattr(peer, "is_vsock", getattr(peer, "es_vsock", False)):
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
        if getattr(peer, "governance", False):
            self.n_gob = max(0, self.n_gob - 1)
        else:
            self.agent_count = max(0, self.agent_count - 1)
        try:
            peer.sock.close()
        except OSError:
            pass

    def run(self):
        """Accept connections, read peer frames and dispatch operations until shutdown."""
        _full_interval = float(os.environ.get("HCMA_FULL_VERIFY_INTERVAL", "300"))
        _last_full = 0.0
        while True:
            events = self.sel.select(timeout=1.0)
            ahora = time.monotonic()
            # Verificación completa PERIÓDICA (backstop): el verify() por-op es incremental desde el
            # checkpoint firmado; acá se re-verifica la cadena completa para no dejar pasar un prefijo
            # adulterado entre barridos. Un fallo se LOGUEA (la defensa primaria es el verify() por-op
            # + head-at-checkpoint); no se cierra el loop.
            if ahora - _last_full >= _full_interval:
                _last_full = ahora
                try:
                    vfull = self.facade.memory.verify(full=True)
                    if not vfull.get("ok"):
                        print(f"[monitor] verificación completa periódica: PROBLEMAS "
                              f"{vfull['problemas'][:3]}", file=sys.stderr, flush=True)
                except Exception as e:
                    print(f"[monitor] verificación completa periódica falló: {e}",
                          file=sys.stderr, flush=True)
            for key, mask in events:
                if isinstance(key.data, tuple) and key.data[0] == "agente":
                    # Agent listening socket (regular or vsock).
                    try:
                        self._accept(key.data[1], governance=False)
                    except OSError:
                        continue
                    continue
                if key.data == "gobernanza":
                    # Human governance listening socket.
                    try:
                        self._accept(self.gov_sock, governance=True)
                    except OSError:
                        continue
                    continue
                peer = key.data
                try:
                    frames = MultiAgentLoop._read(peer)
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
                    if op.get("tipo") == "saludo_sesion" and not peer.greeted and peer.ops == 0:
                        try:
                            self._greet(peer, op)
                        except Exception:
                            self._close(peer)
                            break
                        continue
                    try:
                        self._dispatch(peer, op)
                    except Exception:
                        # transporte/protocolo O excepción inesperada: cierra SOLO este peer, nunca
                        # el loop (regresión #1: un op no-dict podía llegar a op.get() fuera del try
                        # y tirar el monitor entero con un solo frame).
                        self._close(peer)
                        break
            # purgar peers inactivos (idle_timeout) — un agente colgado no retiene el monitor.
            # (hallazgo 5) además, un frame incompleto con goteo lento no retiene el slot: si lleva
            # más de frame_deadline sin completarse, se cierra (deadline por frame).
            for sock, peer in list(self.peers.items()):
                if ahora - peer.last_activity > self.idle_timeout:
                    self._close(peer)
                elif peer.buffer and peer.frame_started is not None                         and ahora - peer.frame_started > self.frame_deadline:
                    self._close(peer)


    # Legacy method aliases for integrations that referenced the monitor internals.
    _leer_boot_id = _read_boot_id
    _legacy_leer_boot_id = _leer_boot_id
    _aceptar = _accept
    _legacy_aceptar = _aceptar
    _leer = _read
    _legacy_leer = _leer
    _despachar = _dispatch
    _legacy_despachar = _despachar
    _saludar = _greet
    _legacy_saludar = _saludar


LoopMultiagente = MultiAgentLoop


def serve(facade, listen_sock, gov_sock=None, max_conns=64, idle_timeout=120.0,
           vsock_sock=None, gov_uids=None, watcher_uids=None):
    """Punto de entrada: corre el event loop multiagente (agente + gobernanza) hasta el cierre.

    `gov_sock` es el socket de GOBERNANZA (opcional): solo acepta las ops humanas de
    incident_lifecycle (allowlist GOBERNANZA_OPS), autenticadas por SO_PEERCRED contra `gov_uids`
    (None = sin validación, para tests in-process). `watcher_uids` es la lista equivalente para
    WATCHER_OPS del socket regular (None = sin validación, tests in-process). `vsock_sock` es el
    socket del virtio-vsock (opcional): los peers que entran por ahí reciben la identidad estable
    de canal "vsock" (#21). Corre en el MISMO hilo/selector: nunca hay un segundo escritor SQLite."""
    loop = MultiAgentLoop(facade, listen_sock, gov_sock=gov_sock,
                           max_conns=max_conns, idle_timeout=idle_timeout,
                           vsock_sock=vsock_sock, gov_uids=gov_uids, watcher_uids=watcher_uids)
    loop.run()


# Historical public entry point.
servir = serve
legacy_servir = servir
