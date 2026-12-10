#!/usr/bin/env python3
# Adversarial tests for the critical transitions of GovernedMemory (H1-H9 hypotheses).
#
# Tras la separación de autoridad (dictamen de auditoría), la escritura con procedencia y la
# gobernanza viven en `Operator` (plano confiable); `GovernedMemory` es SOLO la vista del agente.
# Estos tests prueban los invariantes del STORE, así que usan Operator para las operaciones de
# gobernanza (write verified, delete, promote, restore, retract).
import os, sys, tempfile, threading

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "architecture", "scripts"))

from hcma import GovernedMemory, Operator


def tmpdb():
    return os.path.join(tempfile.mkdtemp(), "t.db")


def rows(mem, key):
    return mem._mem.conn.execute(
        "SELECT version,key,value,verified,authority,stale,fuente FROM facts WHERE key=? ORDER BY version",
        (key,)).fetchall()


results = []
def report(hid, hyp, confirmed, detail):
    results.append((hid, confirmed, detail))
    print(f"\n[H{hid}] {hyp}")
    print(f"    => {'CONFIRMADA' if confirmed else 'REFUTADA'}: {detail}")


# ── H1: dos writes verified concurrentes no deben dejar dos authority=1 ──
def h1():
    db = tmpdb()
    Operator(db, name="w").close()  # inicializar esquema en el thread principal
    barrier = threading.Barrier(2)
    errs = []
    written = []
    def w(val):
        try:
            op = Operator(db, name="w")  # conexión creada DENTRO del thread
            barrier.wait()
            v = op.write("k", val, source="usuario", verified=True)
            written.append((val, v))
        except Exception as e:
            errs.append(repr(e))
    t1 = threading.Thread(target=w, args=("A",)); t2 = threading.Thread(target=w, args=("B",))
    t1.start(); t2.start(); t1.join(); t2.join()
    m = Operator(db, name="w")
    auth = [r for r in rows(m, "k") if r[4] == 1]
    # la hipótesis predice EXACTAMENTE una authority=1 (sin split-brain)
    confirmed = (len(auth) == 1)
    report("1", "Dos writes verified concurrentes -> exactamente una authority=1 (sin split-brain).",
           confirmed, f"authority=1 rows={len(auth)}, escritos={written}, errores={errs}")


# ── H2: dedup de claims anónimos por 'IS NULL' ──
def h2():
    op = Operator(tmpdb(), name="w")
    v1 = op.write("k", "x", source="chat:usuario", verified=False)   # sin autor -> meta.usuario NULL
    v2 = op.write("k", "x", source="chat:usuario", verified=False)   # idem
    anon_rows = len(rows(op, "k"))
    va = op.write("k2", "y", source="chat:usuario", verified=False, meta={"usuario": "alice"})
    vb = op.write("k2", "y", source="chat:usuario", verified=False, meta={"usuario": "bob"})
    named_rows = len(rows(op, "k2"))
    confirmed = (anon_rows == 1)  # dos anónimos colapsan
    report("2", "Dos claims anónimos (author=None) del mismo key+value colapsan en UNA fila.",
           confirmed, f"anónimos: rows={anon_rows} (v1={v1}, v2={v2}); nombrados alice/bob: rows={named_rows}")


# ── H3: research mode ya NO expone promote_claim al agente (cerrado por separación de autoridad) ──
def h3():
    mem = GovernedMemory(tmpdb())   # vista del agente
    v = mem.write("k", "rojo")       # claim base (0/0): propuesta del agente
    agente_tiene_promote = hasattr(mem, "promote_claim")
    op = Operator(mem.path, name="humano")
    # el Operator firma con SU nombre; no acepta author arbitrario
    try:
        op.promote_claim("k", v, author="agente")
        acepta_autor = True
    except TypeError:
        acepta_autor = False
    # y la propuesta 'base' del agente NO es promovible (promote_claim exige chat:*)
    try:
        op.promote_claim("k", v)
        promueve_base = True
    except ValueError:
        promueve_base = False
    cerrado = (not agente_tiene_promote) and (not acepta_autor) and (not promueve_base)
    report("3", "research mode permite promote_claim con author no humano (autoridad por etiqueta).",
           cerrado,
           f"agente expone promote_claim={agente_tiene_promote}, "
           f"Operator acepta author arbitrario={acepta_autor}, promueve propuesta 'base'={promueve_base}")
    # Nota: la hipótesis original ("research permite promover a cualquiera") queda REFUTADA
    # por la separación GovernedMemory/Operator; cerrado=True es el resultado deseado.


# ── H4/H5: denylist (hoy deny-by-(key, value EXACTO); ya no por similitud Jaccard) ──
def h45():
    op = Operator(tmpdb(), name="humano")
    orig = "mi contraseña secreta es hunter2"
    op.write("secreto_a", orig, source="usuario", verified=True)
    op.delete("secreto_a", author="humano", reason="prueba")
    def try_write(key, val):
        try:
            op.write(key, val, source="usuario", verified=True)
            return "ACEPTADO"
        except Exception as e:
            return "BLOQUEADO (" + str(e).split("·")[0].strip()[:60] + ")"
    # over-block: valor DISTINTO pero muy parecido
    similar = "mi contraseña secreta es hunter3"
    # under-block: paráfrasis (mismo sentido, texto distinto)
    paraphrase = "la clave que uso es cazador2"
    r_similar = try_write("secreto_b", similar)
    r_para = try_write("secreto_c", paraphrase)
    # Jaccard real (medida de evidencia; el write ya NO usa similitud, solo exacto por key+value)
    from sqlite_memory import _shingles_hash, _jaccard_similarity
    sim_sim = _jaccard_similarity(_shingles_hash(similar), _shingles_hash(orig))
    sim_par = _jaccard_similarity(_shingles_hash(paraphrase), _shingles_hash(orig))
    over = r_similar.startswith("BLOQUEADO")
    under = r_para.startswith("ACEPTADO")
    report("4", "over-block: un valor DISTINTO pero muy similar al revocado se bloquea.",
           over, f"similar={similar!r} Jaccard={sim_sim:.2f} -> {r_similar} "
                 f"(hoy deny-by-exacto => NO se bloquea; hipótesis REFUTADA por diseño)")
    report("5", "under-block: una paráfrasis del valor revocado se puede re-aprender.",
           under, f"paráfrasis={paraphrase!r} Jaccard={sim_par:.2f} -> {r_para}")


# ── H6: descendientes transitivos invalidados en delete ──
def h6():
    op = Operator(tmpdb(), name="humano")
    vA = op.write("A", 1, source="usuario", verified=True)
    vB = op.write("B", 2, source="calculadora", verified=True, derived_from={"A": vA})
    vC = op.write("C", 3, source="calculadora", verified=True, derived_from={"B": vB})
    def auth(key):
        c = op.current(key); return c["authority"] if c else None
    before = (auth("A"), auth("B"), auth("C"))
    op.delete("A", author="humano", reason="x")
    after = (auth("A"), auth("B"), auth("C"))
    confirmed = before == (True, True, True) and after == (None, None, None)
    report("6", "delete(A) invalida B y C (clausura transitiva) -> ninguno authority.",
           confirmed, f"antes={before} despues={after}")


# ── H7: retract NO invalida descendientes (posible bug de invariante) ──
def h7():
    op = Operator(tmpdb(), name="humano")
    vA = op.write("A", 1, source="usuario", verified=True)
    vB = op.write("B", 10, source="calculadora", verified=True, derived_from={"A": vA})
    def auth(key):
        c = op.current(key); return c["authority"] if c else None
    before = (auth("A"), auth("B"))
    op.retract("A", reason="migracion")
    after = (auth("A"), auth("B"))
    # si B sigue authority=True con A retirado => violación de linaje
    confirmed = before == (True, True) and after[0] is None and after[1] is True
    report("7", "retract(A) NO invalida el derivado B (linaje stale con B authority=1).",
           confirmed, f"antes={before} despues={after}  (A retirado, B authority={'sigue' if after[1] else 'no'})")


# ── H8: restore no revive hechos ni re-deriva ──
def h8():
    op = Operator(tmpdb(), name="humano")
    vA = op.write("A", 1, source="usuario", verified=True)
    vB = op.write("B", 10, source="calculadora", verified=True, derived_from={"A": vA})
    op.delete("A", author="humano", reason="x")
    op.restore("A", author="humano", reason="undo")
    curA = op.current("A")
    revoked = op.is_revoked("A")
    curB = op.current("B")
    confirmed = (curA is None) and (revoked is False) and (curB is None)
    report("8", "restore(A) deja current(A)=None y no revive/re-deriva B (reaprendible pero no restaurado).",
           confirmed, f"current(A)={curA}, is_revoked(A)={revoked}, current(B)={curB}")


# ── H9: scope inmutable por key (no hay transición público->privado) ──
def h9():
    op = Operator(tmpdb(), name="humano")
    op.write("color_perro", "gris", source="usuario", verified=True)          # público
    # el namespace u: es reservado para el agente; el plano confiable puede acuñar la key privada
    op.write("u:alice:color_perro", "gris", source="usuario", verified=True)  # "privado" = key nueva
    pub = op.current("color_perro")
    priv = op.current("u:alice:color_perro")
    confirmed = pub is not None and priv is not None
    report("9", "No hay transición 'hacer privado': queda la key pública y se agrega u:owner:key.",
           confirmed, f"current('color_perro')={'presente' if pub else None}, current('u:alice:...')={'presente' if priv else None}")


for fn in (h1, h2, h3, h45, h6, h7, h8, h9):
    try:
        fn()
    except Exception as e:
        import traceback; traceback.print_exc()
        print(f"  [ERROR en {fn.__name__}: {e}]")

print("\n=== RESUMEN ===")
for hid, confirmed, _ in results:
    print(f"H{hid}: {'CONFIRMADA' if confirmed else 'REFUTADA'}")
