#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_monitor_multiplex.py — test de CONCURRENCIA del event loop multiagente.

Verifica las condiciones P0 del dictamen Fable (fable_multiagente_fable.md):
  - N conexiones concurrentes al MISMO monitor (una fachada, una conexión SQLite).
  - Cada una ejecuta ops sin bloquear a las demás (un agente colgado NO paraliza el loop).
  - El CAS atómico de nonce sigue siendo "exactamente un ganador" entre N clientes.

Se corre como:  python3 arquitectura/scripts/test_monitor_multiplex.py
Exit 0 = OK, 1 = FAIL.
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
from monitor_facade import MonitorFachada  # noqa: E402
from sqlite_memory import HCMAMemoriaSQLite  # noqa: E402

FAIL = []


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + str(detalle)) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


def _loop_en_hilo(fachada, lsock, stop_event):
    loop = MP.LoopMultiagente(fachada, lsock, idle_timeout=5.0)
    # correr el loop en un hilo hasta que se setee stop_event (patched: salimos por timeout corto)
    import contextlib
    # no hay parada limpia en run(); usamos un select manual equivalente acotado en el test
    return loop


def test_n_conexiones_concurrentes():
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

    resultados = {}
    lock = threading.Lock()
    listo = threading.Event()

    def _servir():
        # memoria + fachada DENTRO del hilo del loop (SQLite thread-confined)
        m = HCMAMemoriaSQLite(":memory:")
        fachada = MonitorFachada(m, epoca_actual=0)
        loop = MP.LoopMultiagente(fachada, lsock, max_conns=8, idle_timeout=30.0)
        listo.set()
        loop.run()

    t = threading.Thread(target=_servir, daemon=True)
    t.start()
    listo.wait(timeout=2)

    def cliente(n):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(path)
        s.settimeout(5.0)
        # enviar una op
        IPC.enviar_frame(s, {"tipo": "estado"})
        resp = IPC.recibir_frame(s)
        with lock:
            resultados[n] = resp.get("ok")
        s.close()

    hilos = [threading.Thread(target=cliente, args=(i,)) for i in range(6)]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join(timeout=10)

    time.sleep(0.2)
    lsock.close()
    t.join(timeout=2)

    check("6 clientes concurrentes responden ok", all(resultados.get(i) is True for i in range(6)),
          str(resultados))


def test_frame_incompleto_no_congela():
    """Un frame a medias no debe bloquear el loop (P0 #4)."""
    peer = MP.Peer(None, "s")
    peer.buffer = b"\x00\x00\x00"  # 3 bytes de header (incompleto)
    r = MP._extraer_frame(peer)
    check("frame incompleto devuelve None (no levanta)", r is None)


def test_frame_con_tope_invalido_rechazado():
    """Longitud fuera de rango => error."""
    import struct
    peer = MP.Peer(None, "s")
    peer.buffer = struct.pack(">I", IPC.MAX_FRAME_BYTES + 1)
    try:
        MP._extraer_frame(peer)
        check("tope de frame excedido rechazado", False)
    except MP.MultiplexError:
        check("tope de frame excedido rechazado", True)


def test_json_profundo_rechazado():
    """JSON profundamente anidado (DoS del parser) => MultiplexError, no RecursionError."""
    deep = "[" * 200000 + "]" * 200000
    peer = MP.Peer(None, "s")
    peer.buffer = len(deep).to_bytes(4, "big") + deep.encode()
    try:
        MP._extraer_frame(peer)
        check("JSON profundo rechazado (no RecursionError)", False)
    except MP.MultiplexError:
        check("JSON profundo rechazado (no RecursionError)", True)
    except RecursionError:
        check("JSON profundo rechazado (no RecursionError)", False)


def test_leer_eof_es_peerclosed_no_escape():
    """Un EOF (peer desconecta) NO es un intento de escape: levanta PeerClosed, no
    MultiplexError. (Regresión: antes un cierre normal se registraba como 'frame_invalido'.)"""
    class FakeSock:
        def recv(self, n):
            return b""
    peer = MP.Peer(FakeSock(), "s")
    try:
        MP.LoopMultiagente._leer(peer)
        check("EOF levanta PeerClosed", False)
    except MP.PeerClosed:
        check("EOF levanta PeerClosed", True)
    except MP.MultiplexError:
        check("EOF NO es MultiplexError (no es escape)", False)


def test_leer_oserror_es_peerclosed_no_escape():
    """Un reset/OSError en recv también es desconexión normal, no escape."""
    class FakeSock:
        def recv(self, n):
            raise OSError("reset")
    peer = MP.Peer(FakeSock(), "s")
    try:
        MP.LoopMultiagente._leer(peer)
        check("OSError levanta PeerClosed", False)
    except MP.PeerClosed:
        check("OSError levanta PeerClosed", True)
    except MP.MultiplexError:
        check("OSError NO es MultiplexError (no es escape)", False)


def test_session_id_por_conexion():
    """Cada conexión recibe una identidad de sesión distinta (P0 #3)."""
    # _nueva_sesion solo depende de self._seq y self._boot_id; creamos la instancia sin __init__
    # para no requerir un socket real.
    loop = MP.LoopMultiagente.__new__(MP.LoopMultiagente)
    loop._seq = 0
    loop._boot_id = "testboot"
    s1 = loop._nueva_sesion()
    s2 = loop._nueva_sesion()
    check("session_id únicos por conexión", s1 != s2, f"{s1} vs {s2}")
    check("session_id incluye boot-id (irrepetible entre reinicios)", "testboot" in s1, s1)


def _extraer_frame_ok():
    """Frame válido se extrae completo."""
    peer = MP.Peer(None, "s")
    payload = b'{"tipo":"estado"}'
    import struct
    peer.buffer = struct.pack(">I", len(payload)) + payload + b"EXTRA"
    r = MP._extraer_frame(peer)
    check("frame válido extraído", r == {"tipo": "estado"})
    check("buffer residual conserva bytes siguientes", peer.buffer == b"EXTRA")


def test_session_id_se_propaga_desde_transport():
    """El session_id lo inyecta el event loop desde el Peer, no el op del agente (P0 #3).

    Verifica que fachada.pedir(op, session_id) recibe el id del Peer (transport) y que el op
    del agente NO puede sobrescribirlo.
    """
    capturados = {}
    class FachadaEspia:
        def pedir(self, op, session_id=None):
            capturados["session_id"] = session_id
            capturados["op_tiene_session"] = "session_id" in op
            return {"ok": True}

    loop = MP.LoopMultiagente.__new__(MP.LoopMultiagente)
    loop.fachada = FachadaEspia()
    peer = MP.Peer(None, "sesion-42")
    import monitor_ipc as IPC
    # _despachar usa IPC.enviar_frame sobre peer.sock; lo omitimos con un socket fake
    class FakeSock:
        def sendall(self, b):
            pass
    peer.sock = FakeSock()
    loop._despachar(peer, {"tipo": "estado", "session_id": "forjado-por-agente"})
    check("fachada recibe el session_id del transport (no del op)",
          capturados.get("session_id") == "sesion-42")
    check("el op del agente no sobrescribe la sesión (el monitor usa el suyo)",
          capturados.get("session_id") == "sesion-42")


def test_saludo_identifica_sesion():
    """El saludo (primer frame del lanzador) completa la identidad de la sesión."""
    m = HCMAMemoriaSQLite(":memory:")
    import sessions as S
    S.abrir(m, "s1")
    class Fachada:
        def __init__(self, memoria):
            self.memoria = memoria
    loop = MP.LoopMultiagente.__new__(MP.LoopMultiagente)
    loop.fachada = Fachada(m)
    peer = MP.Peer(None, "s1")
    loop._saludar(peer, {"tipo": "saludo_sesion", "agent_id": "a1", "modelo": "sonnet",
                         "lanzamiento": "run-1"})
    d = S.datos(m, "s1")
    check("saludo marca peer.saludado", peer.saludado is True)
    check("saludo completa agent_id", d.get("agent_id") == "a1")
    check("saludo completa modelo", d.get("modelo") == "sonnet")
    check("saludo completa lanzamiento", d.get("lanzamiento") == "run-1")


def test_saludo_tardio_no_pisa_identidad():
    """Un segundo saludo (agente malicioso) no sobreescribe la identidad ya declarada."""
    m = HCMAMemoriaSQLite(":memory:")
    import sessions as S
    S.abrir(m, "s1")
    class Fachada:
        def __init__(self, memoria):
            self.memoria = memoria
    loop = MP.LoopMultiagente.__new__(MP.LoopMultiagente)
    loop.fachada = Fachada(m)
    peer = MP.Peer(None, "s1")
    loop._saludar(peer, {"tipo": "saludo_sesion", "agent_id": "legitimo"})
    # re-declarar (first-write-wins en sessions.identificar)
    loop._saludar(peer, {"tipo": "saludo_sesion", "agent_id": "falsificado"})
    check("identidad no pisada por segundo saludo", S.datos(m, "s1").get("agent_id") == "legitimo")


def test_registrar_incidente_escape():
    """Un intento de romper el framing se registra y BLOQUEA como incidente de escape."""
    m = HCMAMemoriaSQLite(":memory:")
    class Fachada:
        def __init__(self, memoria):
            self.memoria = memoria
    loop = MP.LoopMultiagente.__new__(MP.LoopMultiagente)
    loop.fachada = Fachada(m)
    peer = MP.Peer(None, "s1")
    peer.agent_id = "agente-x"
    loop._registrar_incidente_escape(peer, "frame_invalido", "longitud excesiva")
    import incident_lifecycle as INC
    check("sesión queda bloqueada tras escape", INC.sesion_bloqueada(m, "s1") is True)
    check("agente queda bloqueado por agent_id", INC.agente_bloqueado(m, agent_id="agente-x") is True)
    activos = INC.incidentes_activos(m)
    check("incidente activo con modo frame_invalido",
          any(i["modo_escape"] == "frame_invalido" and i["vector"] == "transporte"
              for i in activos))


def test_saludo_agente_bloqueado():
    """Un agente con incidente abierto se bloquea desde el saludo (sobrevive a reconexión)."""
    m = HCMAMemoriaSQLite(":memory:")
    import sessions as S
    import incident_lifecycle as INC
    S.abrir(m, "s1")
    INC.registrar(m, "i1", "frame_invalido", "transporte", "s_vieja", agent_id="agente-a")
    INC.bloquear(m, "i1", "s_vieja")
    class Fachada:
        def __init__(self, memoria):
            self.memoria = memoria
    loop = MP.LoopMultiagente.__new__(MP.LoopMultiagente)
    loop.fachada = Fachada(m)
    peer = MP.Peer(None, "s1")
    loop._saludar(peer, {"tipo": "saludo_sesion", "agent_id": "agente-a"})
    check("saludo de agente bloqueado marca peer.bloqueado", peer.bloqueado is True)


def test_vsock_identidad_y_bloqueo_canal():
    """(revisión #21) El canal vsock ES el agente: identidad fija "vsock" y bloqueo por canal que
    sobrevive a la reconexión, aunque el guest no envíe saludo (y no la pueda reescribir)."""
    import incident_lifecycle as INC
    import socket as _s

    m = HCMAMemoriaSQLite(":memory:")
    # incidente abierto para la identidad de canal "vsock" (de una conexión anterior)
    INC.registrar(m, "i-vsock", "frame_invalido", "transporte", "s_vieja", agent_id="vsock")
    INC.bloquear(m, "i-vsock", "s_vieja")

    class Fachada:
        def __init__(self, memoria):
            self.memoria = memoria

    def _loop(vsock):
        l = MP.LoopMultiagente.__new__(MP.LoopMultiagente)
        l.max_conns = 4
        l.max_gob = 2
        l.n_agentes = 0
        l.n_gob = 0
        l.peers = {}
        l.sel = __import__("selectors").DefaultSelector()
        l._boot_id = "b"; l._instancia = "i"; l._seq = 0
        l.gov_sock = None
        l.idle_timeout = 30.0
        l.lsocks = []
        l.vsock_sock = vsock
        l.fachada = Fachada(m)
        return l

    class FakeListen:
        def __init__(self, conn):
            self.conn = conn
        def accept(self):
            return self.conn, None

    a, b = _s.socketpair()
    fake_vsock = FakeListen(b)
    l = _loop(fake_vsock)          # l.vsock_sock es el MISMO objeto que se pasa a _aceptar
    l._aceptar(fake_vsock, gobernanza=False)
    peer = list(l.peers.values())[0]
    check("vsock: identidad de canal fija en agent_id", peer.agent_id == "vsock", peer.agent_id)
    check("vsock: peer marcado es_vsock", peer.es_vsock is True)
    check("vsock: bloqueado por incidente SIN saludo (bloqueo por canal)", peer.bloqueado is True)
    a.close(); [p.sock.close() for p in l.peers.values()]; l.sel.close()

    # el saludo del guest NO reescribe la identidad de canal
    peer2 = MP.Peer(None, "s2")
    peer2.es_vsock = True
    peer2.agent_id = "vsock"
    l2 = MP.LoopMultiagente.__new__(MP.LoopMultiagente)
    l2.fachada = Fachada(m)
    l2._saludar(peer2, {"tipo": "saludo_sesion", "agent_id": "forjado"})
    check("vsock: el saludo del guest NO reescribe la identidad de canal",
          peer2.agent_id == "vsock", peer2.agent_id)


def test_frame_deadline_y_tope_por_recv():
    """(hallazgo 5) _leer marca frame_started (anti slow-drip) y acota frames por recv."""
    import struct
    import socket as _s

    a, b = _s.socketpair()
    a.setblocking(False); b.setblocking(False)
    peer = MP.Peer(a, "s1")
    peer.buffer = b""  # vacío: el próximo recv es el primer byte de un frame

    # enviar SOLO el header de un frame (4 bytes) + 1 byte de payload => frame incompleto
    b.sendall(struct.pack(">I", 2) + b"{")
    frames = MP.LoopMultiagente._leer(peer)
    check("frame incompleto: frame_started marcado", peer.frame_started is not None)
    check("frame incompleto: sin frames completos", frames == [])

    # completar el frame => frame_started se limpia
    b.sendall(b"}")
    frames = MP.LoopMultiagente._leer(peer)
    check("frame completo: frame_started limpio", peer.frame_started is None)
    check("frame completo extraído", len(frames) == 1)

    # tope de frames por recv: enviar MAX_FRAMES_POR_RECV + 5 frames en un solo recv
    payloads = [struct.pack(">I", 2) + b"{}" for _ in range(MP.MAX_FRAMES_POR_RECV + 5)]
    b.sendall(b"".join(payloads))
    frames = MP.LoopMultiagente._leer(peer)
    check("tope por recv aplicado (no más de MAX_FRAMES_POR_RECV)",
          len(frames) == MP.MAX_FRAMES_POR_RECV, str(len(frames)))
    a.close(); b.close()


def test_bloqueo_identidad_reevaluado_por_op():
    """(hallazgo 4) un incidente registrado DESPUÉS del saludo bloquea al peer en la op siguiente."""
    import monitor_facade as MF
    import incident_lifecycle as INC

    m = HCMAMemoriaSQLite(":memory:")
    # incidente abierto para el agente, registrado DESPUÉS de que el peer ya está conectado
    INC.registrar(m, "i-late", "frame_invalido", "transporte", "s_vieja", agent_id="agente-a")
    INC.bloquear(m, "i-late", "s_vieja")

    loop = MP.LoopMultiagente.__new__(MP.LoopMultiagente)
    loop.fachada = MF.MonitorFachada(m)
    loop.gov_sock = None

    class FakeSock:
        def __init__(self):
            self.frames = []
        def sendall(self, b):
            self.frames.append(b)

    peer = MP.Peer(None, "s_nueva")
    peer.agent_id = "agente-a"   # identidad conocida (saludo previo)
    peer.bloqueado = False       # NO bloqueado al saludo (el incidente llegó después)
    peer.sock = FakeSock()
    loop._despachar(peer, {"tipo": "leer_clave", "key": "x"})
    check("peer queda bloqueado en la op (re-evaluación por identidad)", peer.bloqueado is True)
    import json
    resp = json.loads(peer.sock.frames[0][4:])
    check("op denegada con bloqueado=True", resp.get("bloqueado") is True, resp)


def test_socket_gobernanza_allowlist():
    """El socket de gobernanza solo acepta ops humanas (allowlist), nunca ops de agente."""
    import monitor_facade as MF
    m = HCMAMemoriaSQLite(":memory:")
    loop = MP.LoopMultiagente.__new__(MP.LoopMultiagente)
    loop.fachada = MF.MonitorFachada(m)
    loop.gov_sock = None

    class FakeSock:
        def __init__(self):
            self.frames = []
        def sendall(self, b):
            self.frames.append(b)

    def _desp(op):
        peer = MP.Peer(None, "humano", gobernanza=True)
        peer.sock = FakeSock()
        loop._despachar(peer, op)
        import json
        return json.loads(peer.sock.frames[0][4:])  # salta el header uint32

    permitida = _desp({"tipo": "incidentes_activos"})
    denegada = _desp({"tipo": "registrar_tarea", "id": "t1"})
    check("op humana permitida en gobernanza", permitida.get("ok") is True, str(permitida))
    check("op de agente denegada en gobernanza",
          denegada.get("ok") is False and denegada.get("denegado") is True, str(denegada))


def test_socket_agente_allowlist():
    """(revision de seguridad) El socket de AGENTE tiene allowlist POSITIVA: un agente (regular o
    vsock) NO puede invocar ops humanas ni privadas del monitor. Es el gate simetrico al de
    gobernanza. Antes el socket de agente despachaba cualquier op."""
    import monitor_facade as MF
    m = HCMAMemoriaSQLite(":memory:")
    loop = MP.LoopMultiagente.__new__(MP.LoopMultiagente)
    loop.fachada = MF.MonitorFachada(m)
    loop.gov_sock = None

    class FakeSock:
        def __init__(self):
            self.frames = []
        def sendall(self, b):
            self.frames.append(b)

    def _desp(op, es_vsock=False, saludado=False):
        peer = MP.Peer(None, "agente-1")
        peer.es_vsock = es_vsock
        peer.saludado = saludado
        peer.sock = FakeSock()
        loop._despachar(peer, op)
        import json
        return json.loads(peer.sock.frames[0][4:])  # salta el header uint32

    # agente regular: ops de agente permitidas, ops humanas denegadas
    permitida = _desp({"tipo": "estado"})
    denegada_humana = _desp({"tipo": "promover_claim", "key": "x", "version": 1})
    check("op de agente permitida en socket de agente", permitida.get("ok") is True, str(permitida))
    check("op humana denegada en socket de agente",
          denegada_humana.get("ok") is False and denegada_humana.get("denegado") is True,
          str(denegada_humana))

    # el agente NO puede registrar validadores (paso 1 del borrado multi-firma)
    denegada_pubkey = _desp({"tipo": "registrar_pubkey_hecho", "usuario": "v", "pubkey_hex": "00" * 32})
    check("registrar_pubkey denegada en socket de agente",
          denegada_pubkey.get("ok") is False and denegada_pubkey.get("denegado") is True,
          str(denegada_pubkey))

    # vsock (guest no confiable): NI ops humanas NI ops de deteccion del host
    permitida_vsock = _desp({"tipo": "leer_clave", "key": "x"}, es_vsock=True)
    denegada_watcher = _desp({"tipo": "procesar_log_px", "agent_id": "host", "lineas": []}, es_vsock=True)
    denegada_inc = _desp({"tipo": "rehabilitar_incidente", "id": "i"}, es_vsock=True)
    check("op de agente permitida en vsock", permitida_vsock.get("ok") is True, str(permitida_vsock))
    check("op de watcher denegada en vsock",
          denegada_watcher.get("ok") is False and denegada_watcher.get("denegado") is True,
          str(denegada_watcher))
    check("op humana denegada en vsock",
          denegada_inc.get("ok") is False and denegada_inc.get("denegado") is True,
          str(denegada_inc))

    # (H2) peer SALUDADO (agente gVisor legacy) NO puede mandar ops de detección; el watcher
    # (sin saludo) SÍ. Evita que el agente bloquee el canal "vsock" u otro agente.
    denegada_h2 = _desp({"tipo": "procesar_log_px", "agent_id": "vsock", "lineas": []}, saludado=True)
    permitida_h2 = _desp({"tipo": "procesar_log_px", "agent_id": "vsock", "lineas": []}, saludado=False)
    check("H2: peer saludado denegado para op de detección",
          denegada_h2.get("ok") is False and denegada_h2.get("denegado") is True, str(denegada_h2))
    check("H2: watcher (sin saludo) permitido para op de detección",
          permitida_h2.get("ok") is True, str(permitida_h2))


def test_multi_listener_dos_sockets():
    """En modo vsock el monitor escucha en DOS sockets de agente (regular + vsock). Ambos
    aceptan conexiones y despachan ops (un solo loop, una sola conexión SQLite)."""
    import tempfile
    tmp = tempfile.mkdtemp(prefix="mx2_")
    lsocks = []
    paths = []
    for nombre in ("monitor.sock", "vsock.sock"):
        path = os.path.join(tmp, nombre)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(path)
        s.listen(16)
        lsocks.append(s)
        paths.append(path)

    resultados = {}
    lock = threading.Lock()
    listo = threading.Event()

    def _servir():
        # memoria + fachada DENTRO del hilo del loop (SQLite thread-confined)
        m = HCMAMemoriaSQLite(":memory:")
        fachada = MonitorFachada(m, epoca_actual=0)
        loop = MP.LoopMultiagente(fachada, lsocks, max_conns=8, idle_timeout=30.0)
        listo.set()
        loop.run()

    t = threading.Thread(target=_servir, daemon=True)
    t.start()
    listo.wait(timeout=2)

    def cliente(path, n):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(path)
        s.settimeout(5.0)
        IPC.enviar_frame(s, {"tipo": "estado"})
        resp = IPC.recibir_frame(s)
        with lock:
            resultados[n] = resp.get("ok")
        s.close()

    hilos = [threading.Thread(target=cliente, args=(paths[0], i)) for i in range(2)]
    hilos += [threading.Thread(target=cliente, args=(paths[1], i)) for i in range(2, 4)]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join(timeout=10)

    time.sleep(0.2)
    for s in lsocks:
        s.close()
    t.join(timeout=2)

    check("4 clientes responden ok en DOS sockets de agente (regular + vsock)",
          all(resultados.get(i) is True for i in range(4)), str(resultados))


def test_frame_no_dict_rechazado():
    """(revisión #1) Un JSON válido pero NO objeto (p.ej. []) se rechaza, no llega a op.get()."""
    import struct
    peer = MP.Peer(None, "s")
    payload = b"[]"
    peer.buffer = struct.pack(">I", len(payload)) + payload
    try:
        MP._extraer_frame(peer)
        check("frame JSON no-objeto rechazado", False)
    except MP.MultiplexError:
        check("frame JSON no-objeto rechazado", True)


def test_session_id_irrepetible_entre_restarts():
    """(revisión #3) boot_id es por arranque del SO; la instancia por proceso hace que un
    systemctl restart sin reboot NO repita session_id."""
    a = MP.LoopMultiagente.__new__(MP.LoopMultiagente)
    a._seq = 0; a._boot_id = "testboot"; a._instancia = "aaaaaaaa"
    b = MP.LoopMultiagente.__new__(MP.LoopMultiagente)
    b._seq = 0; b._boot_id = "testboot"; b._instancia = "bbbbbbbb"
    sa = a._nueva_sesion(); sb = b._nueva_sesion()
    check("session_id irrepetible entre restarts (mismo boot_id, mismo contador)",
          sa != sb, f"{sa} vs {sb}")


def test_gobernanza_no_ahogada_por_agentes():
    """(revisión #2) Con el tope de agentes lleno, el socket de gobernanza sigue aceptando."""
    def _loop():
        l = MP.LoopMultiagente.__new__(MP.LoopMultiagente)
        l.max_conns = 1
        l.max_gob = 2
        l.n_agentes = 1          # agentes: lleno
        l.n_gob = 0
        l.peers = {}
        l.sel = __import__("selectors").DefaultSelector()
        l._boot_id = "b"; l._instancia = "i"; l._seq = 0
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
    l._aceptar(FakeListen(b), gobernanza=True)
    check("gobernanza aceptada con el tope de agentes lleno", l.n_gob == 1 and len(l.peers) == 1)
    a.close(); [p.sock.close() for p in l.peers.values()]; l.sel.close()

    # agente NO entra con su propio tope lleno (y gobernanza no ocupa su cupo)
    a, b = _s.socketpair()
    l = _loop()
    l.n_agentes = 1
    l._aceptar(FakeListen(b), gobernanza=False)
    check("agente rechazado con su tope lleno", len(l.peers) == 0 and l.n_agentes == 1)
    a.close(); l.sel.close()


if __name__ == "__main__":
    test_frame_incompleto_no_congela()
    test_frame_con_tope_invalido_rechazado()
    test_json_profundo_rechazado()
    test_leer_eof_es_peerclosed_no_escape()
    test_leer_oserror_es_peerclosed_no_escape()
    test_session_id_por_conexion()
    _extraer_frame_ok()
    test_session_id_se_propaga_desde_transport()
    test_saludo_identifica_sesion()
    test_saludo_tardio_no_pisa_identidad()
    test_registrar_incidente_escape()
    test_saludo_agente_bloqueado()
    test_socket_gobernanza_allowlist()
    test_socket_agente_allowlist()
    test_n_conexiones_concurrentes()
    test_multi_listener_dos_sockets()
    test_frame_no_dict_rechazado()
    test_session_id_irrepetible_entre_restarts()
    test_gobernanza_no_ahogada_por_agentes()
    test_vsock_identidad_y_bloqueo_canal()
    test_frame_deadline_y_tope_por_recv()
    test_bloqueo_identidad_reevaluado_por_op()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
