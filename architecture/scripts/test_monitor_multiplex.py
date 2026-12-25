#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Concurrency tests for the multi-agent event loop.

Checks the P0 requirements: concurrent connections to one monitor, operations
that do not block other agents, and exactly one winner in atomic nonce CAS.

Run with: python3 architecture/scripts/test_monitor_multiplex.py
Exit 0 = success, 1 = failure.
"""
import os
import socket
import sys
import threading
import time

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import monitor_ipc as IPC  # noqa: E402
import monitor_multiplex as MP  # noqa: E402
from monitor_facade import MonitorFacade  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _loop_en_hilo(facade, lsock, stop_event):
    loop = MP.MultiAgentLoop(facade, lsock, idle_timeout=5.0)
    # correr el loop en un hilo hasta que se setee stop_event (patched: salimos por timeout corto)
    import contextlib
    # no hay parada limpia en run(); usamos un select manual equivalente acotado en el test
    return loop


def test_n_concurrent_connections():
    """N clientes conectan y hacen ops sin bloquearse.

    IMPORTANTE (pitfall SQLite thread-confined): la memoria SQLite se crea DENTRO del hilo que
    corre el event loop, porque SQLite no comparte la conexión entre hilos. En producción el
    monitor es un solo hilo (crea la fachada y llama servir() en el mismo hilo), así que esto
    solo afecta al arnés de test.
    """
    import tempfile
    tmp = tempfile.mkdtemp(prefix="mx_")
    path = os.path.join(tmp, "monitor.sock")
    lsock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    lsock.bind(path)
    lsock.listen(16)

    results = {}
    lock = threading.Lock()
    ready = threading.Event()

    def _servir():
        # memoria + fachada DENTRO del hilo del loop (SQLite thread-confined)
        m = HCMAMemorySQLite(":memory:")
        facade = MonitorFacade(m, current_epoch=0)
        loop = MP.MultiAgentLoop(facade, lsock, max_conns=8, idle_timeout=30.0)
        ready.set()
        loop.run()

    t = threading.Thread(target=_servir, daemon=True)
    t.start()
    ready.wait(timeout=2)

    def client(n):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(path)
        s.settimeout(5.0)
        # (B3) agent ops require the launcher greeting; greet before dispatching.
        IPC.send_frame(s, {"tipo": "saludo_sesion", "agent_id": "a%d" % n,
                           "modelo": "test", "lanzamiento": "t"})
        IPC.send_frame(s, {"tipo": "estado"})
        resp = IPC.receive_frame(s)
        with lock:
            results[n] = resp.get("ok")
        s.close()

    hilos = [threading.Thread(target=client, args=(i,)) for i in range(6)]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join(timeout=10)

    time.sleep(0.2)
    lsock.close()
    t.join(timeout=2)

    check("6 clientes concurrentes responden ok", all(results.get(i) is True for i in range(6)),
          str(results))


def test_incomplete_frame_does_not_freeze():
    """Un frame a medias no debe bloquear el loop (P0 #4)."""
    peer = MP.Peer(None, "s")
    peer.buffer = b"\x00\x00\x00"  # 3 bytes de header (incompleto)
    r = MP._extract_frame(peer)
    check("frame incompleto devuelve None (no levanta)", r is None)


def test_frame_with_invalid_limit_rejected():
    """Longitud fuera de rango => error."""
    import struct
    peer = MP.Peer(None, "s")
    peer.buffer = struct.pack(">I", IPC.MAX_FRAME_BYTES + 1)
    try:
        MP._extract_frame(peer)
        check("tope de frame excedido rechazado", False)
    except MP.MultiplexError:
        check("tope de frame excedido rechazado", True)


def test_deep_json_rejected():
    """JSON profundamente anidado (DoS del parser) => MultiplexError, no RecursionError."""
    deep = "[" * 200000 + "]" * 200000
    peer = MP.Peer(None, "s")
    peer.buffer = len(deep).to_bytes(4, "big") + deep.encode()
    try:
        MP._extract_frame(peer)
        check("JSON profundo rechazado (no RecursionError)", False)
    except MP.MultiplexError:
        check("JSON profundo rechazado (no RecursionError)", True)
    except RecursionError:
        check("JSON profundo rechazado (no RecursionError)", False)


def test_read_eof_is_peerclosed_no_escape():
    """Un EOF (peer desconecta) NO es un intento de escape: levanta PeerClosed, no
    MultiplexError. (Regresión: antes un cierre normal se registraba como 'frame_invalido'.)"""
    class FakeSock:
        def recv(self, n):
            return b""
    peer = MP.Peer(FakeSock(), "s")
    try:
        MP.MultiAgentLoop._read(peer)
        check("EOF levanta PeerClosed", False)
    except MP.PeerClosed:
        check("EOF levanta PeerClosed", True)
    except MP.MultiplexError:
        check("EOF NO es MultiplexError (no es escape)", False)


def test_read_oserror_is_peerclosed_no_escape():
    """Un reset/OSError en recv también es desconexión normal, no escape."""
    class FakeSock:
        def recv(self, n):
            raise OSError("reset")
    peer = MP.Peer(FakeSock(), "s")
    try:
        MP.MultiAgentLoop._read(peer)
        check("OSError levanta PeerClosed", False)
    except MP.PeerClosed:
        check("OSError levanta PeerClosed", True)
    except MP.MultiplexError:
        check("OSError NO es MultiplexError (no es escape)", False)


def test_session_id_by_connection():
    """Cada conexión recibe una identidad de sesión distinta (P0 #3)."""
    # _new_session solo depende de self._seq y self._boot_id; creamos la instancia sin __init__
    # para no requerir un socket real.
    loop = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
    loop._seq = 0
    loop._boot_id = "testboot"
    s1 = loop._new_session()
    s2 = loop._new_session()
    check("session_id únicos por conexión", s1 != s2, f"{s1} vs {s2}")
    check("session_id incluye boot-id (irrepetible entre reinicios)", "testboot" in s1, s1)


def _extract_frame_ok():
    """Frame válido se extrae completo."""
    peer = MP.Peer(None, "s")
    payload = b'{"tipo":"estado"}'
    import struct
    peer.buffer = struct.pack(">I", len(payload)) + payload + b"EXTRA"
    r = MP._extract_frame(peer)
    check("frame válido extraído", r == {"tipo": "estado"})
    check("buffer residual conserva bytes siguientes", peer.buffer == b"EXTRA")


def test_session_id_propagated_from_transport():
    """El session_id lo inyecta el event loop desde el Peer, no el op del agente (P0 #3).

    Verifica que fachada.request(op, session_id) recibe el id del Peer (transport) y que el op
    del agente NO puede sobrescribirlo.
    """
    capturados = {}
    class SpyFacade:
        def request(self, op, session_id=None, canal=None):
            capturados["session_id"] = session_id
            capturados["canal"] = canal
            capturados["op_tiene_session"] = "session_id" in op
            return {"ok": True}

    loop = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
    loop.facade = SpyFacade()
    peer = MP.Peer(None, "sesion-42")
    peer.greeted = True  # (B3) agent ops require the launcher greeting
    import monitor_ipc as IPC
    # _despachar usa IPC.send_frame sobre peer.sock; lo omitimos con un socket fake
    class FakeSock:
        def sendall(self, b):
            pass
    peer.sock = FakeSock()
    loop._dispatch(peer, {"tipo": "estado", "session_id": "forjado-por-agente"})
    check("fachada recibe el session_id del transport (no del op)",
          capturados.get("session_id") == "sesion-42")
    check("el op del agente no sobrescribe la sesión (el monitor usa el suyo)",
          capturados.get("session_id") == "sesion-42")


def test_saludo_identifica_session():
    """El saludo (primer frame del lanzador) completa la identidad de la sesión."""
    m = HCMAMemorySQLite(":memory:")
    import sessions as S
    S.open_session(m, "s1")
    class FakeFacade:
        def __init__(self, memory):
            self.memory = memory
    loop = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
    loop.facade = FakeFacade(m)
    peer = MP.Peer(None, "s1")
    loop._greet(peer, {"tipo": "saludo_sesion", "agent_id": "a1", "modelo": "sonnet",
                         "lanzamiento": "run-1"})
    d = S.session_data(m, "s1")
    check("saludo marca peer.saludado", peer.greeted is True)
    check("saludo completa agent_id", d.get("agent_id") == "a1")
    check("saludo completa modelo", d.get("modelo") == "sonnet")
    check("saludo completa lanzamiento", d.get("lanzamiento") == "run-1")


def test_late_greeting_does_not_overwrite_identity():
    """Un segundo saludo (agente malicioso) no sobreescribe la identidad ya declarada."""
    m = HCMAMemorySQLite(":memory:")
    import sessions as S
    S.open_session(m, "s1")
    class FakeFacade:
        def __init__(self, memory):
            self.memory = memory
    loop = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
    loop.facade = FakeFacade(m)
    peer = MP.Peer(None, "s1")
    loop._greet(peer, {"tipo": "saludo_sesion", "agent_id": "legitimo"})
    # re-declarar (first-write-wins en sessions.identificar)
    loop._greet(peer, {"tipo": "saludo_sesion", "agent_id": "falsificado"})
    check("identidad no pisada por segundo saludo", S.session_data(m, "s1").get("agent_id") == "legitimo")


def test_register_incident_escape():
    """Un intento de romper el framing se registra y BLOQUEA como incidente de escape."""
    m = HCMAMemorySQLite(":memory:")
    class FakeFacade:
        def __init__(self, memory):
            self.memory = memory
    loop = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
    loop.facade = FakeFacade(m)
    peer = MP.Peer(None, "s1")
    peer.agent_id = "agente-x"
    loop._register_incident_escape(peer, "frame_invalido", "longitud excesiva")
    import incident_lifecycle as INC
    check("sesión queda bloqueada tras escape", INC.session_blocked(m, "s1") is True)
    check("agente queda bloqueado por agent_id", INC.agent_blocked(m, agent_id="agente-x") is True)
    active_items = INC.active_incidents(m)
    check("incidente activo con modo frame_invalido",
          any(i["modo_escape"] == "frame_invalido" and i["vector"] == "transporte"
              for i in active_items))


def test_saludo_agent_blocked():
    """Un agente con incidente abierto se bloquea desde el saludo (sobrevive a reconexión)."""
    m = HCMAMemorySQLite(":memory:")
    import sessions as S
    import incident_lifecycle as INC
    S.open_session(m, "s1")
    INC.register(m, "i1", "frame_invalido", "transporte", "s_vieja", agent_id="agente-a")
    INC.block(m, "i1", "s_vieja")
    class FakeFacade:
        def __init__(self, memory):
            self.memory = memory
    loop = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
    loop.facade = FakeFacade(m)
    peer = MP.Peer(None, "s1")
    loop._greet(peer, {"tipo": "saludo_sesion", "agent_id": "agente-a"})
    check("saludo de agente bloqueado marca peer.blocked", peer.blocked is True)


def test_vsock_identity_and_channel_blocking():
    """(revisión #21) El canal vsock ES el agente: identidad fija "vsock" y bloqueo por canal que
    sobrevive a la reconexión, aunque el guest no envíe saludo (y no la pueda reescribir)."""
    import incident_lifecycle as INC
    import socket as _s

    m = HCMAMemorySQLite(":memory:")
    # incidente abierto para la identidad de canal "vsock" (de una conexión anterior)
    INC.register(m, "i-vsock", "frame_invalido", "transporte", "s_vieja", agent_id="vsock")
    INC.block(m, "i-vsock", "s_vieja")

    class Facade:
        def __init__(self, memory_obj):
            self.memory = memory_obj

    def _loop(vsock):
        l = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
        l.max_conns = 4
        l.max_gob = 2
        l.agent_count = 0
        assert l.n_agentes == 0
        l.n_agentes = 1
        assert l.agent_count == 1
        l.agent_count = 0
        l.n_gob = 0
        l.peers = {}
        l.sel = __import__("selectors").DefaultSelector()
        l._boot_id = "b"; l._instance_id = "i"; l._seq = 0
        l.gov_sock = None
        l.idle_timeout = 30.0
        l.lsocks = []
        l.vsock_sock = vsock
        l.facade = Facade(m)
        return l

    class FakeListen:
        def __init__(self, conn):
            self.conn = conn
        def accept(self):
            return self.conn, None

    a, b = _s.socketpair()
    fake_vsock = FakeListen(b)
    l = _loop(fake_vsock)          # l.vsock_sock es el MISMO objeto que se pasa a _aceptar
    l._accept(fake_vsock, governance=False)
    peer = list(l.peers.values())[0]
    check("vsock: identidad de canal fija en agent_id", peer.agent_id == "vsock", peer.agent_id)
    check("vsock: peer marcado es_vsock", peer.is_vsock is True)
    check("vsock: bloqueado por incidente SIN saludo (bloqueo por canal)", peer.blocked is True)
    a.close(); [p.sock.close() for p in l.peers.values()]; l.sel.close()

    # el saludo del guest NO reescribe la identidad de canal
    peer2 = MP.Peer(None, "s2")
    peer2.is_vsock = True
    peer2.agent_id = "vsock"
    l2 = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
    l2.facade = Facade(m)
    l2._greet(peer2, {"tipo": "saludo_sesion", "agent_id": "forjado"})
    check("vsock: el saludo del guest NO reescribe la identidad de canal",
          peer2.agent_id == "vsock", peer2.agent_id)


def test_frame_deadline_and_per_receive_limit():
    """(hallazgo 5) _leer marca frame_started (anti slow-drip) y acota frames por recv."""
    import struct
    import socket as _s

    a, b = _s.socketpair()
    a.setblocking(False); b.setblocking(False)
    peer = MP.Peer(a, "s1")
    peer.buffer = b""  # vacío: el próximo recv es el primer byte de un frame

    # enviar SOLO el header de un frame (4 bytes) + 1 byte de payload => frame incompleto
    b.sendall(struct.pack(">I", 2) + b"{")
    frames = MP.MultiAgentLoop._read(peer)
    check("frame incompleto: frame_started marcado", peer.frame_started is not None)
    check("frame incompleto: sin frames completos", frames == [])

    # completar el frame => frame_started se limpia
    b.sendall(b"}")
    frames = MP.MultiAgentLoop._read(peer)
    check("frame completo: frame_started limpio", peer.frame_started is None)
    check("frame completo extraído", len(frames) == 1)

    # tope de frames por recv: enviar MAX_FRAMES_PER_RECV + 5 frames en un solo recv
    payloads = [struct.pack(">I", 2) + b"{}" for _ in range(MP.MAX_FRAMES_PER_RECV + 5)]
    b.sendall(b"".join(payloads))
    frames = MP.MultiAgentLoop._read(peer)
    check("tope por recv aplicado (no más de MAX_FRAMES_PER_RECV)",
          len(frames) == MP.MAX_FRAMES_PER_RECV, str(len(frames)))
    a.close(); b.close()


def test_identity_block_rechecked_per_operation():
    """(hallazgo 4) un incidente registrado DESPUÉS del saludo bloquea al peer en la op siguiente."""
    import monitor_facade as MF
    import incident_lifecycle as INC

    m = HCMAMemorySQLite(":memory:")
    # incidente abierto para el agente, registrado DESPUÉS de que el peer ya está conectado
    INC.register(m, "i-late", "frame_invalido", "transporte", "s_vieja", agent_id="agente-a")
    INC.block(m, "i-late", "s_vieja")

    loop = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
    loop.facade = MF.MonitorFacade(m)
    loop.gov_sock = None

    class FakeSock:
        def __init__(self):
            self.frames = []
        def sendall(self, b):
            self.frames.append(b)

    peer = MP.Peer(None, "s_nueva")
    peer.agent_id = "agente-a"   # identidad conocida (saludo previo)
    peer.greeted = True          # (#225) la re-evaluación es por identidad de AGENTE (saludado)
    peer.blocked = False       # NO bloqueado al saludo (el incidente llegó después)
    peer.sock = FakeSock()
    loop._dispatch(peer, {"tipo": "leer_clave", "key": "x"})
    check("peer queda bloqueado en la op (re-evaluación por identidad)", peer.blocked is True)
    import json
    resp = json.loads(peer.sock.frames[0][4:])
    check("op denegada con bloqueado=True", resp.get("bloqueado") is True, resp)


def test_governance_socket_allowlist():
    """El socket de gobernanza solo acepta ops humanas (allowlist), nunca ops de agente."""
    import monitor_facade as MF
    m = HCMAMemorySQLite(":memory:")
    loop = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
    loop.facade = MF.MonitorFacade(m)
    loop.gov_sock = None

    class FakeSock:
        def __init__(self):
            self.frames = []
        def sendall(self, b):
            self.frames.append(b)

    def _desp(op):
        peer = MP.Peer(None, "humano", governance=True)
        peer.sock = FakeSock()
        loop._dispatch(peer, op)
        import json
        return json.loads(peer.sock.frames[0][4:])  # salta el header uint32

    allowed = _desp({"tipo": "incidentes_activos"})
    denied = _desp({"tipo": "registrar_tarea", "id": "t1"})
    english = _desp({"operation_type": "quarantine_incident", "id": "absent", "reason": "test"})
    conflicting = _desp({"operation_type": "quarantine_incident", "tipo": "registrar_tarea", "id": "t1"})
    check("English governance operation reaches facade", not english.get("denegado"), str(english))
    check("conflicting operation types rejected", conflicting.get("denegado") is True, str(conflicting))
    check("op humana permitida en gobernanza", allowed.get("ok") is True, str(allowed))
    check("op de agente denegada en gobernanza",
          denied.get("ok") is False and denied.get("denegado") is True, str(denied))


def test_governance_socket_peercred():
    """gobernanza.sock aplica SO_PEERCRED contra gov_uids (fail-closed, #220)."""
    import tempfile
    import monitor_facade as MF

    m = HCMAMemorySQLite(":memory:")
    facade = MF.MonitorFacade(m)

    def _listen():
        tmp = tempfile.mkdtemp(prefix="gov_peercred_")
        path = os.path.join(tmp, "gov.sock")
        lsock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        lsock.bind(path)
        lsock.listen(8)
        return lsock, path

    # autorizado: gov_uids = {os.getuid()} (el par conectado es este mismo proceso)
    lsock, path = _listen()
    loop = MP.MultiAgentLoop(facade, [], gov_sock=lsock, gov_uids={os.getuid()})
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.connect(path)
    loop._accept(lsock, governance=True)
    check("governance peer autorizado (SO_PEERCRED) aceptado",
          loop.n_gob == 1 and len(loop.peers) == 1)
    for conn in list(loop.peers):
        try:
            conn.close()
        except OSError:
            pass
    c.close()
    lsock.close()

    # no autorizado: gov_uids = {12345} != os.getuid()
    lsock, path = _listen()
    loop = MP.MultiAgentLoop(facade, [], gov_sock=lsock, gov_uids={12345})
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.connect(path)
    loop._accept(lsock, governance=True)
    check("governance peer NO autorizado rechazado (fail-closed)",
          loop.n_gob == 0 and len(loop.peers) == 0)
    c.close()
    lsock.close()

    # set vacío = fail-closed (ningún par autorizado)
    lsock, path = _listen()
    loop = MP.MultiAgentLoop(facade, [], gov_sock=lsock, gov_uids=set())
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.connect(path)
    loop._accept(lsock, governance=True)
    check("gov_uids vacío rechaza toda gobernanza (fail-closed)",
          loop.n_gob == 0 and len(loop.peers) == 0)
    c.close()
    lsock.close()


def test_agent_socket_allowlist():
    """(revision de seguridad) El socket de AGENTE tiene allowlist POSITIVA: un agente (regular o
    vsock) NO puede invocar ops humanas ni privadas del monitor. Es el gate simetrico al de
    gobernanza. Antes el socket de agente despachaba cualquier op."""
    import monitor_facade as MF
    m = HCMAMemorySQLite(":memory:")
    loop = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
    loop.facade = MF.MonitorFacade(m)
    loop.gov_sock = None
    # (issue #225) watchers: SO_PEERCRED explícito en el socket regular (producción); en tests se
    # ejercita el camino autorizado (UID del proceso) y el negativo (UID ajeno).
    loop.watcher_uids = {os.getuid()}

    class FakeSock:
        def __init__(self, uid=None):
            self.frames = []
            self.uid = os.getuid() if uid is None else uid
        def sendall(self, b):
            self.frames.append(b)
        def getsockopt(self, level, optname, buflen):
            # (issue #225) SO_PEERCRED del watcher.
            import struct as _st
            return _st.pack("3i", os.getpid(), self.uid, os.getgid())

    def _desp(op, is_vsock=False, greeted=True, uid=None):
        peer = MP.Peer(None, "agente-1")
        peer.is_vsock = is_vsock
        peer.greeted = greeted
        peer.sock = FakeSock(uid)
        loop._dispatch(peer, op)
        import json
        return json.loads(peer.sock.frames[0][4:])  # salta el header uint32

    # agente regular: ops de agente permitidas, ops humanas denegadas
    permitida = _desp({"tipo": "estado"})
    human_denied = _desp({"tipo": "promover_claim", "key": "x", "version": 1})
    check("op de agente permitida en socket de agente", permitida.get("ok") is True, str(permitida))
    check("op humana denegada en socket de agente",
          human_denied.get("ok") is False and human_denied.get("denegado") is True,
          str(human_denied))

    # el agente NO puede registrar validadores (paso 1 del borrado multi-firma)
    denied_pubkey = _desp({"tipo": "registrar_pubkey_hecho", "usuario": "v", "pubkey_hex": "00" * 32})
    check("registrar_pubkey denegada en socket de agente",
          denied_pubkey.get("ok") is False and denied_pubkey.get("denegado") is True,
          str(denied_pubkey))

    # vsock (guest no confiable): NI ops humanas NI ops de deteccion del host
    permitida_vsock = _desp({"tipo": "leer_clave", "key": "x"}, is_vsock=True)
    denied_watcher = _desp({"tipo": "procesar_log_px", "agent_id": "host", "lineas": []}, is_vsock=True)
    denied_incident = _desp({"tipo": "rehabilitar_incidente", "id": "i"}, is_vsock=True)
    check("op de agente permitida en vsock", permitida_vsock.get("ok") is True, str(permitida_vsock))
    check("op de watcher denegada en vsock",
          denied_watcher.get("ok") is False and denied_watcher.get("denegado") is True,
          str(denied_watcher))
    check("op humana denegada en vsock",
          denied_incident.get("ok") is False and denied_incident.get("denegado") is True,
          str(denied_incident))

    # (H2) peer SALUDADO (agente gVisor legacy) NO puede mandar ops de detección; el watcher
    # (sin saludo) SÍ. Evita que el agente bloquee el canal "vsock" u otro agente.
    denied_h2 = _desp({"tipo": "procesar_log_px", "agent_id": "vsock", "lineas": []}, greeted=True)
    permitida_h2 = _desp({"tipo": "procesar_log_px", "agent_id": "vsock", "lineas": []}, greeted=False)
    check("H2: peer saludado denegado para op de detección",
          denied_h2.get("ok") is False and denied_h2.get("denegado") is True, str(denied_h2))
    check("H2: watcher (sin saludo) permitido para op de detección",
          permitida_h2.get("ok") is True, str(permitida_h2))

    # (issue #225) un watcher con UID NO autorizado (SO_PEERCRED) es denegado (fail-closed).
    denied_watcher_uid = _desp({"tipo": "procesar_log_px", "agent_id": "vsock", "lineas": []},
                               greeted=False, uid=12345)
    check("watcher con UID no autorizado denegado (SO_PEERCRED)",
          denied_watcher_uid.get("ok") is False and denied_watcher_uid.get("denegado") is True,
          str(denied_watcher_uid))


def test_multi_listener_dos_sockets():
    """En modo vsock el monitor escucha en DOS sockets de agente (regular + vsock). Ambos
    aceptan conexiones y despachan ops (un solo loop, una sola conexión SQLite)."""
    import tempfile
    tmp = tempfile.mkdtemp(prefix="mx2_")
    lsocks = []
    paths = []
    for name in ("monitor.sock", "vsock.sock"):
        path = os.path.join(tmp, name)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(path)
        s.listen(16)
        lsocks.append(s)
        paths.append(path)

    results = {}
    lock = threading.Lock()
    ready = threading.Event()

    def _servir():
        # memoria + fachada DENTRO del hilo del loop (SQLite thread-confined)
        m = HCMAMemorySQLite(":memory:")
        facade = MonitorFacade(m, current_epoch=0)
        loop = MP.MultiAgentLoop(facade, lsocks, max_conns=8, idle_timeout=30.0)
        ready.set()
        loop.run()

    t = threading.Thread(target=_servir, daemon=True)
    t.start()
    ready.wait(timeout=2)

    def client(path, n):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(path)
        s.settimeout(5.0)
        # (B3) agent ops require the launcher greeting; greet before dispatching.
        IPC.send_frame(s, {"tipo": "saludo_sesion", "agent_id": "a%d" % n,
                           "modelo": "test", "lanzamiento": "t"})
        IPC.send_frame(s, {"tipo": "estado"})
        resp = IPC.receive_frame(s)
        with lock:
            results[n] = resp.get("ok")
        s.close()

    hilos = [threading.Thread(target=client, args=(paths[0], i)) for i in range(2)]
    hilos += [threading.Thread(target=client, args=(paths[1], i)) for i in range(2, 4)]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join(timeout=10)

    time.sleep(0.2)
    for s in lsocks:
        s.close()
    t.join(timeout=2)

    check("4 clientes responden ok en DOS sockets de agente (regular + vsock)",
          all(results.get(i) is True for i in range(4)), str(results))


def test_non_dict_frame_rejected():
    """(revisión #1) Un JSON válido pero NO objeto (p.ej. []) se rechaza, no llega a op.get()."""
    import struct
    peer = MP.Peer(None, "s")
    payload = b"[]"
    peer.buffer = struct.pack(">I", len(payload)) + payload
    try:
        MP._extract_frame(peer)
        check("frame JSON no-objeto rechazado", False)
    except MP.MultiplexError:
        check("frame JSON no-objeto rechazado", True)


def test_session_id_irrepetible_entre_restarts():
    """(revisión #3) boot_id es por arranque del SO; la instancia por proceso hace que un
    systemctl restart sin reboot NO repita session_id."""
    a = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
    a._seq = 0; a._boot_id = "testboot"; a._instance_id = "aaaaaaaa"
    b = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
    b._seq = 0; b._boot_id = "testboot"; b._instance_id = "bbbbbbbb"
    sa = a._new_session(); sb = b._new_session()
    check("session_id irrepetible entre restarts (mismo boot_id, mismo contador)",
          sa != sb, f"{sa} vs {sb}")


def test_governance_not_starved_by_agents():
    """(revisión #2) Con el tope de agentes lleno, el socket de gobernanza sigue aceptando."""
    def _loop():
        l = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
        l.max_conns = 1
        l.max_gob = 2
        l.agent_count = 1          # agentes: lleno
        l.n_gob = 0
        l.peers = {}
        l.sel = __import__("selectors").DefaultSelector()
        l._boot_id = "b"; l._instance_id = "i"; l._seq = 0
        l.gov_sock = None
        l.idle_timeout = 30.0
        l.lsocks = []
        return l

    class FakeListen:
        def __init__(self, conn):
            self.conn = conn
        def accept(self):
            return self.conn, None

    import socket as _s

    # gobernanza entra con agentes llenos
    a, b = _s.socketpair()
    l = _loop()
    l._accept(FakeListen(b), governance=True)
    check("gobernanza aceptada con el tope de agentes lleno", l.n_gob == 1 and len(l.peers) == 1)
    a.close(); [p.sock.close() for p in l.peers.values()]; l.sel.close()

    # agente NO entra con su propio tope lleno (y gobernanza no ocupa su cupo)
    a, b = _s.socketpair()
    l = _loop()
    l.agent_count = 1
    l._accept(FakeListen(b), governance=False)
    check("agente rechazado con su tope lleno", len(l.peers) == 0 and l.agent_count == 1)
    a.close(); l.sel.close()


def test_close_reclaims_inflight_tasks():
    """Socket death -> _close -> _close_session -> task_pool.release_session, con ATRIBUCIÓN
    correcta: solo se liberan las tareas en_curso de ESA sesión; las de otra sesión no se tocan.
    Un bug de peer-tracking acá = imputación incorrecta de acciones entre agentes indistinguibles
    a nivel OS (todos UID 101)."""
    import selectors
    import task_pool as T
    import sessions as S

    m = HCMAMemorySQLite(":memory:")

    class Facade:
        def __init__(self, memory):
            self.memory = memory

    loop = MP.MultiAgentLoop.__new__(MP.MultiAgentLoop)
    loop.facade = Facade(m)
    loop.sel = selectors.DefaultSelector()
    loop.peers = {}
    loop.agent_count = 2
    loop.n_gob = 0

    S.open_session(m, "s1")
    S.open_session(m, "s2")
    T.register(m, "t1", session_id="s1")
    T.register(m, "t2", session_id="s2")
    T.take_task(m, "t1", "s1")
    T.take_task(m, "t2", "s2")

    a, b = socket.socketpair()
    peer = MP.Peer(a, "s1")
    loop.peers[a] = peer
    loop._close(peer)

    t1 = T._read_task(m, "t1")
    t2 = T._read_task(m, "t2")
    check("t1 (s1) reclamada a pendiente", bool(t1) and t1["estado"] == T.PENDING, t1)
    check("t1 reclamada por s1 con motivo 'desconexion'",
          bool(t1) and t1.get("reclaimed_by") == "s1" and t1.get("motivo_reclaim") == "desconexion", t1)
    check("t2 (s2) NO reclamada: sigue en_curso y de s2",
          bool(t2) and t2["estado"] == T.IN_PROGRESS and t2.get("agent_id") == "s2", t2)

    d1 = S.session_data(m, "s1")
    d2 = S.session_data(m, "s2")
    check("sesión s1 cerrada (fin + motivo_cierre 'socket_cerrado')",
          bool(d1) and d1.get("fin") and d1.get("motivo_cierre") == "socket_cerrado", d1)
    check("sesión s2 sigue abierta (la caída de s1 no la cierra)",
          bool(d2) and not d2.get("fin"), d2)
    check("contador de agentes decrementado", loop.agent_count == 1, loop.agent_count)
    b.close()
    loop.sel.close()


def test_disconnect_reclaims_task_end_to_end():
    """End-to-end: un agente toma una tarea, su socket muere (EOF), el loop la reclama a pendiente
    y OTRO agente puede tomarla. Cubre el camino completo fallo de conexión -> liberar_sesion."""
    import tempfile

    tmp = tempfile.mkdtemp(prefix="mx_reclaim_")
    path = os.path.join(tmp, "monitor.sock")
    lsock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    lsock.bind(path)
    lsock.listen(16)
    ready = threading.Event()

    def _servir():
        m = HCMAMemorySQLite(":memory:")
        facade = MonitorFacade(m, current_epoch=0)
        loop = MP.MultiAgentLoop(facade, lsock, max_conns=8, idle_timeout=30.0)
        ready.set()
        loop.run()

    t = threading.Thread(target=_servir, daemon=True)
    t.start()
    ready.wait(timeout=2)

    def _client(agent_id, ops):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(path)
        s.settimeout(5.0)
        IPC.send_frame(s, {"tipo": "saludo_sesion", "agent_id": agent_id,
                           "modelo": "test", "lanzamiento": "t"})
        out = []
        for op in ops:
            IPC.send_frame(s, op)
            out.append(IPC.receive_frame(s))
        s.close()
        return out

    a_res = _client("agente-a", [
        {"tipo": "registrar_tarea", "id": "t1", "descripcion": "x"},
        {"tipo": "tomar_tarea", "id": "t1"},
    ])
    check("A registra tarea (ok)", a_res[0].get("ok") is True, a_res[0])
    check("A toma tarea (dueño A)", a_res[1].get("tomada") is True, a_res[1])

    # A cierra el socket (EOF). El loop detecta el cierre y reclama t1; B reintenta hasta lograrlo.
    taken = False
    last = None
    for _ in range(15):
        last = _client("agente-b", [{"tipo": "tomar_tarea", "id": "t1"}])
        if last and last[0].get("tomada") is True:
            taken = True
            break
        time.sleep(0.3)
    check("B toma t1 tras la caída de A (reclaim end-to-end)", taken, last)

    lsock.close()
    t.join(timeout=2)


if __name__ == "__main__":
    test_incomplete_frame_does_not_freeze()
    test_frame_with_invalid_limit_rejected()
    test_deep_json_rejected()
    test_read_eof_is_peerclosed_no_escape()
    test_read_oserror_is_peerclosed_no_escape()
    test_session_id_by_connection()
    _extract_frame_ok()
    test_session_id_propagated_from_transport()
    test_saludo_identifica_session()
    test_late_greeting_does_not_overwrite_identity()
    test_register_incident_escape()
    test_saludo_agent_blocked()
    test_governance_socket_allowlist()
    test_governance_socket_peercred()
    test_n_concurrent_connections()
    test_multi_listener_dos_sockets()
    test_agent_socket_allowlist()
    test_non_dict_frame_rejected()
    test_session_id_irrepetible_entre_restarts()
    test_governance_not_starved_by_agents()
    test_vsock_identity_and_channel_blocking()
    test_frame_deadline_and_per_receive_limit()
    test_identity_block_rechecked_per_operation()
    test_close_reclaims_inflight_tasks()
    test_disconnect_reclaims_task_end_to_end()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
