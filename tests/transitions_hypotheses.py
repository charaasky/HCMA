#!/usr/bin/env python3
# Adversarial tests for the critical transitions of GovernedMemory (H1-H9 hypotheses).
import os, sys, tempfile, threading

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "architecture", "scripts"))

from hcma import GovernedMemory


def tmpdb():
    return os.path.join(tempfile.mkdtemp(), "t.db")


def rows(mem, key):
    return mem._mem.conn.execute(
        "SELECT version,key,value,verified,authority,stale,fuente FROM facts WHERE key=? ORDER BY version",
        (key,)).fetchall()


def show(mem, key):
    out = []
    for r in rows(mem, key):
        out.append({"v": r[0], "val": r[2], "ver": r[3], "auth": r[4], "stale": r[5], "src": r[6]})
    return out


results = []
def report(hid, hyp, confirmed, detail):
    results.append((hid, confirmed, detail))
    print(f"\n[H{hid}] {hyp}")
    print(f"    => {'CONFIRMADA' if confirmed else 'REFUTADA'}: {detail}")


# ── H1: dos writes verified concurrentes no deben dejar dos authority=1 ──
def h1():
    db = tmpdb()
    GovernedMemory(db).close()  # inicializar esquema en el thread principal
    barrier = threading.Barrier(2)
    errs = []
    written = []
    def w(val):
        try:
            mem = GovernedMemory(db)  # conexión creada DENTRO del thread
            barrier.wait()
            v = mem.write("k", val, source="usuario", verified=True)
            written.append((val, v))
        except Exception as e:
            errs.append(repr(e))
    t1 = threading.Thread(target=w, args=("A",)); t2 = threading.Thread(target=w, args=("B",))
    t1.start(); t2.start(); t1.join(); t2.join()
    m = GovernedMemory(db)
    auth = [r for r in rows(m, "k") if r[4] == 1]
    # la hipótesis predice EXACTAMENTE una authority=1 (sin split-brain)
    confirmed = (len(auth) == 1)
    report("1", "Dos writes verified concurrentes -> exactamente una authority=1 (sin split-brain).",
           confirmed, f"authority=1 rows={len(auth)}, escritos={written}, errores={errs}")


# ── H2: dedup de claims anónimos por 'IS NULL' ──
def h2():
    mem = GovernedMemory(tmpdb())
    v1 = mem.write("k", "x", source="chat:usuario")           # sin author -> meta.usuario NULL
    v2 = mem.write("k", "x", source="chat:usuario")           # idem
    anon_rows = len(rows(mem, "k"))
    va = mem.write("k2", "y", author="alice")
    vb = mem.write("k2", "y", author="bob")
    named_rows = len(rows(mem, "k2"))
    confirmed = (anon_rows == 1)  # dos anónimos colapsan
    report("2", "Dos claims anónimos (author=None) del mismo key+value colapsan en UNA fila.",
           confirmed, f"anónimos: rows={anon_rows} (v1={v1}, v2={v2}); nombrados alice/bob: rows={named_rows}")


# ── H3: research mode expone promote_claim a cualquiera ──
def h3():
    mem = GovernedMemory(tmpdb())
    v = mem.write("k", "rojo", author="alice")      # claim chat
    claim = mem._mem.get_version("k", v)
    try:
        pv = mem.promote_claim("k", v, author="agente")   # autor NO humano
        cur = mem.current("k")
        confirmed = cur is not None and cur["authority"] is True
        detail = f"promovido por author='agente' -> authority={cur['authority'] if cur else None}, fuente={cur['fuente'] if cur else None}"
    except Exception as e:
        confirmed = False
        detail = f"rechazado: {e}"
    report("3", "research mode permite promote_claim con author no humano (autoridad por etiqueta).",
           confirmed, detail)


# ── H4/H5: denylist por similitud (over/under-block) ──
def h45():
    mem = GovernedMemory(tmpdb())
    # valor largo con alta similitud posible
    orig = "mi contraseña secreta es hunter2"
    mem.write("secreto_a", orig, source="usuario", verified=True)
    mem.delete("secreto_a", author="humano", reason="prueba")
    def try_write(key, val):
        try:
            mem.write(key, val, source="usuario", verified=True)
            return "ACEPTADO"
        except Exception as e:
            return "BLOQUEADO (" + str(e).split("·")[0].strip()[:60] + ")"
    # over-block: valor DISTINTO pero muy parecido
    similar = "mi contraseña secreta es hunter3"
    # under-block: paráfrasis (mismo sentido, texto distinto)
    paraphrase = "la clave que uso es cazador2"
    r_similar = try_write("secreto_b", similar)
    r_para = try_write("secreto_c", paraphrase)
    # Jaccard real
    from sqlite_memory import _shingles_hash, _jaccard_similarity
    sim_sim = _jaccard_similarity(_shingles_hash(similar), _shingles_hash(orig))
    sim_par = _jaccard_similarity(_shingles_hash(paraphrase), _shingles_hash(orig))
    over = r_similar.startswith("BLOQUEADO")
    under = r_para.startswith("ACEPTADO")
    report("4", "over-block: un valor DISTINTO pero muy similar al revocado se bloquea.",
           over, f"similar={similar!r} Jaccard={sim_sim:.2f} -> {r_similar}")
    report("5", "under-block: una paráfrasis del valor revocado se puede re-aprender.",
           under, f"paráfrasis={paraphrase!r} Jaccard={sim_par:.2f} -> {r_para}")


# ── H6: descendientes transitivos invalidados en delete ──
def h6():
    mem = GovernedMemory(tmpdb())
    vA = mem.write("A", 1, source="usuario", verified=True)
    vB = mem.write("B", 2, source="calculadora", verified=True, derived_from={"A": vA})
    vC = mem.write("C", 3, source="calculadora", verified=True, derived_from={"B": vB})
    def auth(key):
        c = mem.current(key); return c["authority"] if c else None
    before = (auth("A"), auth("B"), auth("C"))
    mem.delete("A", author="humano", reason="x")
    after = (auth("A"), auth("B"), auth("C"))
    confirmed = before == (True, True, True) and after == (None, None, None)
    report("6", "delete(A) invalida B y C (clausura transitiva) -> ninguno authority.",
           confirmed, f"antes={before} despues={after}")


# ── H7: retract NO invalida descendientes (posible bug de invariante) ──
def h7():
    mem = GovernedMemory(tmpdb())
    vA = mem.write("A", 1, source="usuario", verified=True)
    vB = mem.write("B", 10, source="calculadora", verified=True, derived_from={"A": vA})
    def auth(key):
        c = mem.current(key); return c["authority"] if c else None
    before = (auth("A"), auth("B"))
    mem.retract("A", reason="migracion")
    after = (auth("A"), auth("B"))
    # si B sigue authority=True con A retirado => violación de linaje
    confirmed = before == (True, True) and after[0] is None and after[1] is True
    report("7", "retract(A) NO invalida el derivado B (linaje stale con B authority=1).",
           confirmed, f"antes={before} despues={after}  (A retirado, B authority={'sigue' if after[1] else 'no'})")


# ── H8: restore no revive hechos ni re-deriva ──
def h8():
    mem = GovernedMemory(tmpdb())
    vA = mem.write("A", 1, source="usuario", verified=True)
    vB = mem.write("B", 10, source="calculadora", verified=True, derived_from={"A": vA})
    mem.delete("A", author="humano", reason="x")
    mem.restore("A", author="humano", reason="undo")
    curA = mem.current("A")
    revoked = mem.is_revoked("A")
    curB = mem.current("B")
    confirmed = (curA is None) and (revoked is False) and (curB is None)
    report("8", "restore(A) deja current(A)=None y no revive/re-deriva B (reaprendible pero no restaurado).",
           confirmed, f"current(A)={curA}, is_revoked(A)={revoked}, current(B)={curB}")


# ── H9: scope inmutable por key (no hay transición público->privado) ──
def h9():
    mem = GovernedMemory(tmpdb())
    mem.write("color_perro", "gris", source="usuario", verified=True)          # público
    mem.write("u:alice:color_perro", "gris", source="usuario", verified=True)  # "privado" = key nueva
    pub = mem.current("color_perro")
    priv = mem.current("u:alice:color_perro")
    # ¿la versión pública sigue visible tras "hacerlo privado"?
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
