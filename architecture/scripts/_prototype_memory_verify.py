# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Prototype v3 in-memory HCMAMemory store and pint dimensional/formula verifier."""
import math
import os
import re
import sys

from _prototype_llm import ureg

_PROTO_MOD = None


def _bind_proto(mod):
    global _PROTO_MOD
    _PROTO_MOD = mod


def _proto():
    return _PROTO_MOD or sys.modules.get("prototype") or sys.modules[__name__]

def _token_num(s):
    """Parse a numeric token using the AR/ES locale thousands heuristic: groups of three indicate thousands; otherwise the separator is decimal."""
    s = s.strip().replace(" ", "")
    if not s:
        return None
    if "," in s and "." in s:
        if s.rfind(",") > s.rfind("."):
            s = s.replace(".", "").replace(",", ".")
        else:
            s = s.replace(",", "")
    elif "," in s:
        s = s.replace(",", "") if re.fullmatch(r"-?\d{1,3}(,\d{3})+", s) else s.replace(",", ".")
    elif "." in s:
        if re.fullmatch(r"-?\d{1,3}(\.\d{3})+", s):
            s = s.replace(".", "")
    try:
        x = float(s)
    except (TypeError, ValueError):
        return None
    return x if math.isfinite(x) else None


def _num(v):
    """Convert the first number in a value to float using the thousands heuristic, or return None."""
    if isinstance(v, bool) or isinstance(v, (dict, list, tuple)):
        return None
    m = re.search(r"-?\d[\d.,]*", str(v))
    return _token_num(m.group()) if m else None


def _separate_value_unit(v):
    """Return (magnitude, unit) for a value such as '1.5 USD/kg' or '1500 USD/t'."""
    if isinstance(v, bool) or isinstance(v, (dict, list, tuple)):
        return None, ""
    if isinstance(v, (int, float)):
        return float(v), ""
    s = str(v).strip()
    m = re.search(r"-?\d[\d.,]*", s)
    if not m:
        return None, ""
    num = _token_num(m.group())
    unit_name = s[m.end():].strip().strip("=~:.").strip()
    return num, unit_name


def _has_conflict(model_facts, web_facts, tol=0.25):
    """Compare numeric values by key, converting compatible parsed units with Pint. Return True for a conflict, False for agreement, or None when inconclusive."""
    comparados = 0
    no_comparables = 0
    conflicto = False
    for k, v_model in model_facts.items():
        if k not in web_facts:
            continue
        a_num, a_unit = _separate_value_unit(v_model)
        b_num, b_unit = _separate_value_unit(web_facts[k])
        if a_num is None or b_num is None:
            no_comparables += 1
            continue
        if a_unit and b_unit and a_unit != b_unit:
            n_a = _normalize_unit(a_unit)
            n_b = _normalize_unit(b_unit)
            if n_a and n_b:
                b_num = _proto()._convert_value(b_num, b_unit, a_unit)
            else:
                no_comparables += 1  # moneda/sin dimensión → no comparable
                continue
        comparados += 1
        denom = max(abs(a_num), abs(b_num), 1e-9)
        if abs(a_num - b_num) / denom > tol:
            conflicto = True
    if conflicto:
        return True
    if comparados == 0:
        return None
    if no_comparables > 0:
        return None
    return False


class HCMAMemory:
    """Memoria versionada: solo `verified` es canónico; los derivados se invalidan.

    - `current(key)`  → última versión VERIFIED (para cálculo).
    - `candidates(key)`→ observaciones posteriores unverified/stale (conflictos).
    - Al escribir una nueva versión verified, se marcan `stale` sus descendientes
      (`derived_from`), así un resultado derivado nunca queda verified con un input viejo.
    """

    def __init__(self, seq_start=0):
        self.facts = {}
        self.log = []
        # Monotonic counter. When persisting HCMA, set seq_start to the last version + 1 to
        # avoid version collisions and keep lineage versions strictly earlier.
        self._seq = seq_start

    def write(self, key, value, unit="", source="base", verified=False, meta=None,
              derived_from=None):
        # `verified` is derived, not declared. A calculator result without derived_from
        # cannot certify itself: trusted derived sources require nonempty lineage.
        derived_from = derived_from or {}
        # A no-op rewrite of the same verified value must not invalidate descendants (B2).
        cur = self.current(key)
        if (cur is not None and verified and cur["value"] == value
                and cur["unit"] == unit and cur["fuente"] == source
                and cur["derived_from"] == derived_from):
            return cur["version"]
        if source == "calculadora" and not derived_from:
            verified = False
        elif self._auto_dependency(key, derived_from):
            # Direct or transitive self-dependency on an earlier version creates a lineage cycle.
            # Do not self-verify.
            verified = False
        else:
            verified = bool(verified) and source in TRUSTED_SOURCES and self._lineage_ok(derived_from)
        self._seq += 1
        version = self._seq
        fact = {"key": key, "value": value, "unit": unit, "version": version,
                "authority": verified, "verified": verified, "stale": False,
                "fuente": source, "meta": meta or {}, "derived_from": derived_from}
        if verified:
            for f in self.facts.get(key, []):
                if f["authority"]:
                    f["authority"] = False
            self._invalidate_descendants(key)
        self.facts.setdefault(key, []).append(fact)
        self.log.append({"op": "write", "key": key, "value": value, "unit": unit,
                         "version": version, "verified": verified, "fuente": source})
        return version

    def _auto_dependency(self, key, derived_from):
        """True si `key` es alcanzable transitivamente desde las deps (auto-dependencia/ciclo)."""
        visitados = set()
        pila = list((derived_from or {}).keys())
        while pila:
            k = pila.pop()
            if k == key:
                return True
            if k in visitados:
                continue
            visitados.add(k)
            f = self.current(k)
            if f is not None:
                pila.extend((f.get("derived_from") or {}).keys())
        return False

    def _lineage_ok(self, derived_from):
        """True si cada dependencia declarada sigue siendo current, verified y con la misma versión."""
        for k, v in (derived_from or {}).items():
            f = self.current(k)
            if f is None or not f["verified"] or f["stale"] or f["version"] != v:
                return False
        return True

    def _invalidate_descendants(self, key):
        """Marca stale (transitivamente) todo fact derivado de una versión previa de `key`.

        Se propaga por VERSIÓN EXACTA: cuando un fact `kk@v` queda stale, solo se invalidan
        los descendientes con `derived_from[kk] == v` (no los de `kk@v'` con v'>v)."""
        def invalidate(k, ver):
            for kk, facts in self.facts.items():
                for f in facts:
                    df = f.get("derived_from") or {}
                    if df.get(k) == ver and not f["stale"]:
                        f["stale"] = True
                        f["authority"] = False
                        invalidate(kk, f["version"])
        for old in list(self.facts.get(key, [])):
            if old.get("verified") and not old.get("stale"):
                invalidate(key, old["version"])

    def current(self, key):
        for f in reversed(self.facts.get(key, [])):
            if f["authority"] and f["verified"] and not f["stale"]:
                return f
        return None

    def candidates(self, key):
        """Observaciones posteriores a la versión vigente (unverified/stale), no las ya superadas."""
        cur = self.current(key)
        cv = cur["version"] if cur else -1
        return [f for f in self.facts.get(key, []) if f["version"] > cv
                and (not f["verified"] or f["stale"])]

    def state(self):
        """Estado canónico para el LLM y reporte: SIN `verified` (no exponer el estado interno
        de confianza al LLM, para no sesgarlo ni dejarlo auto-certificarse)."""
        out = {}
        for k in self.facts:
            f = self.current(k)
            if f is not None:
                out[k] = {"value": f["value"], "unit": f["unit"], "fuente": f["fuente"]}
        return out

    def all_verified(self, keys):
        """Propagación de contaminación: True solo si TODOS los inputs existen y son verified.
        (Evita la verdad vacía de all([]).)"""
        keys = list(keys)
        if not keys:
            return False
        for k in keys:
            f = self.current(k)
            if f is None or not f["verified"] or f["stale"]:
                return False
        return True

    def pending_unverified(self):
        """Hechos que todavía necesitan validación: unverified/stale y posteriores a la versión
        vigente (si existe). No reporta versiones ya superadas por una versión current verified."""
        out = {}
        for k, v in self.facts.items():
            cur = self.current(k)
            if cur is None:
                pend = [f for f in v if not f["verified"] or f["stale"]]
            else:
                pend = [f for f in v if f["version"] > cur["version"]
                        and (not f["verified"] or f["stale"])]
            if pend:
                out[k] = pend
        return out

    def search(self, query, top_k=5, min_score=0.5):
        """Recupera hechos vigentes (verified) por consulta. Determinista (overlap de tokens
        sobre state()). Misma interfaz que HCMAMemorySQLite.search (que usa FTS5).
        `min_score` evita cortar el pipeline córtex por un match débil de una sola palabra."""
        state = self.state()
        if not state:
            return []
        qt = set(_proto()._tokens(query))
        if not qt:
            return []
        scored = []
        for key, v in state.items():
            txt = f"{key} {v.get('value', '')} {v.get('unit', '')}"
            inter = qt & set(_proto()._tokens(txt))
            if inter:
                scored.append((len(inter) / len(qt), key, v))
        scored = [(s, k, v) for (s, k, v) in scored if s >= min_score]
        if not scored:
            return []
        scored.sort(key=lambda x: (-x[0], x[1]))
        return [{"key": k, "value": v.get("value"), "unit": v.get("unit"),
                 "fuente": v.get("fuente"), "score": round(s, 3)}
                for (s, k, v) in scored[:top_k]]


class HCMAState:
    def __init__(self):
        self.web_enabled = os.environ.get("ARQ_WEB", "1") == "1"   # búsqueda web real presente
        self.frontier_budget = 1
        self.frontier_calls = 0
        self.frontier_failed = set()


# La verificación real es la PROCEDENCIA; el rango y la dimensión son red de seguridad.
# `refuerzo`/`orquestador` NO están aquí a propósito: la confianza de un uso de skill se
# hereda de sus dependencias (linaje), no de una etiqueta de fuente (ver skills.py).
# Las fuentes confiables son SOLO autoridades independientes. `test` NO es una autoridad:
# es un resultado mecánico, y su confianza se HEREDA por linaje (`calculadora`), no por una
# etiqueta de fuente. (La auto-promoción `source='test', verified=True` fue el bypass del
# postmortem de skills; jamás reintroducir una fuente para desbloquear un verified bloqueado.)
TRUSTED_SOURCES = {"calculadora", "usuario", "ingeniero", "tabla"}

# Expected canonical dimension/unit per quantity. Convert to that unit before range
# comparison and reject units with incompatible dimensions.
DIMENSIONES = {
    "carga_diseno_kN": "kN",
    "momento_maximo_kNm": "kN*m",
    "cortante_kN": "kN",
    "seccion_requerida_cm3": "cm**3",
    "potencia_W": "W",
    "potencia_kW": "kW",
    "corriente_A": "A",
    "seccion_cable_mm2": "mm**2",
    "diametro_cable_mm": "mm",
    "resistencia_ohm": "ohm",
    "peso_cobre_kg": "kg",
    "presion_buje_MPa": "MPa",
    "velocidad_superficial_m_s": "m/s",
    "pv_MPa_m_s": "MPa*m/s",
    "peso_viga_t_hormigon_kg": "kg",
}

# Dimensional ambiguity: units can share a dimension but differ in meaning (torque
# kN·m versus energy J). Enforce a textual allowlist of normalized forms.
VALID_UNITS = {
    "momento_maximo_kNm": {"N*m", "kN*m", "N*mm", "kN*cm"},
    "seccion_requerida_cm3": {"cm**3", "mm**3", "m**3"},
    "seccion_cable_mm2": {"mm**2", "cm**2", "m**2"},
}


def _normalize_unit(u):
    """Convert a readable unit such as kN·m or cm3 to a Pint-parseable form. Return None for currency or an empty unit."""
    u = str(u).strip()
    if u in ("", "1", "dimensionless"):
        return "dimensionless"
    if "USD" in u or "ARS" in u or "$" in u:
        return None  # moneda: no aplica chequeo dimensional
    u = (u.replace("·", "*").replace("²", "**2").replace("³", "**3")
          .replace("Ω", "ohm").replace("µ", "u").replace("μ", "u"))
    # Common joined units before the exponent: kNm→kN*m, Nmm→N*mm, etc.
    for a, b in (("kNmm", "kN*mm"), ("Nmm", "N*mm"), ("kNm", "kN*m"),
                 ("kgm", "kg*m"), ("Nm", "N*m"), ("kNcm", "kN*cm")):
        u = u.replace(a, b)
    # exponente: m2/mm2/cm3/s2/... → m**2/mm**2/cm**3/s**2
    u = re.sub(r"\b([a-zA-Z]+)([23])\b", r"\1**\2", u)
    return u


def _convert_to_canonical(val, unit, canonical_unit):
    """Convert a value to its canonical Pint unit and return (magnitude, error). Error is None when parsing and dimensions match."""
    n_unit = _normalize_unit(unit)
    n_canon = _normalize_unit(canonical_unit)
    if n_unit is None or n_canon is None:
        return val, "moneda/sin dimensión no comparable"
    try:
        q = ureg.Quantity(val, n_unit)
        c = ureg.Quantity(1.0, n_canon)
    except Exception as e:
        return val, f"unidad no parseable: {e}"
    if q.dimensionality != c.dimensionality:
        return val, f"dimensión {q.dimensionality} ≠ esperada {c.dimensionality}"
    return float(q.to(n_canon).magnitude), None


def verify(quantities, ranges, dimensiones=None, allowlist=None):
    """Verify quantity ranges and dimensions. The domain supplies dimensiones and allowlist; core defaults support standalone tests."""
    if dimensiones is None:
        dimensiones = DIMENSIONES
    if allowlist is None:
        allowlist = VALID_UNITS
    errs = []
    for q in quantities:
        name = q.get("name", "?")
        val = q.get("value")
        unit = q.get("unit", "")
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            errs.append(f"{name}: non-numeric value ({val!r})")
            continue
        if isinstance(val, float) and (math.isnan(val) or math.isinf(val)):
            errs.append(f"{name}: NaN/infinite value")
            continue
        if not unit:
            errs.append(f"{name}: missing unit")
            continue
        canon = dimensiones.get(name)
        mag = val
        if canon is not None:
            n_unit = _normalize_unit(unit)
            allow = allowlist.get(name)
            if allow is not None and n_unit not in allow:
                errs.append(f"{name}: unit '{unit}' not allowed (expected {allow})")
                continue
            mag, dimerr = _convert_to_canonical(val, unit, canon)
            if dimerr:
                errs.append(f"{name}: {dimerr}")
                continue
        else:
            norm = _normalize_unit(unit)
            if norm is not None:
                try:
                    ureg.Quantity(val, norm)
                except Exception:
                    errs.append(f"{name}: unrecognized unit '{unit}'")
        lo, hi = ranges.get(name, (None, None))
        if lo is not None and hi is not None and not (lo <= mag <= hi):
            errs.append(f"{name}: {val} {unit} outside range [{lo}, {hi}]")
    return (not errs, errs)

