#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""action_governance.py — `necesidad` and `autorizacion` primitives (Fable P0).

Closes the gap of a goal-executor WITHOUT a planner: what was missing was for the system to
DISTINGUISH between 'describing a gap' and 'ACTING on it', and for no effectful action to run
without an explicit, current, single-use human PERMISSION.

Names (Fable): the intentions/permissions namespace is SEPARATE from beliefs (claims), because they
are 'I want / I am allowed', not 'I know / such thing is true'.

  necesidad:<id>    modelo or capabilities.py  -> what is missing + RISK CLASS
  autorizacion:<cid>  ONLY human (HMAC signature) -> hash(action+params), single use, expiry

SIGNATURE (NOT an arbitrary string): the authorization is signed with the active scheme (default
ML-DSA; asymmetric signature). The RUNTIME only holds the PUBLIC KEY (`asymmetric_signature.load_public_key`), with which
it can VERIFY but NOT SIGN. The PRIVATE key lives outside the repo and outside the agent process
(`~/.config/hcma/humano_ed25519.key`), only touched by the human's CLI. Thus the LLM/runtime cannot
self-consent: it can verify signatures, never issue them.

Default-deny invariant: no effectful connector runs without a current `autorizacion` whose HMAC
signature is VALID and whose action hash matches EXACTLY the action and its parameters. The check
lives in the `connectors.py` dispatcher, not in the planner.

Risk classes (STATIC table per connector, written by a human, never by the LLM):
  0 = pure/sandbox (no effects)           -> does not ask for authorization
  1 = reversible/bounded (temp files)     -> groupable by objective
  2 = install/network/money/proprietary data/long compute -> individual, never remembered

Fable principles applied:
  - 'autorizar' is NOT 'promover': permission is orthogonal to epistemic grade.
  - The use destination is single-use + expiry; if the action changes, it asks again.
  - No answer -> blocked (does not self-consent).
"""
import hashlib
import json
import os
import sys
import time

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import asymmetric_signature as FA  # noqa: E402  (active scheme: the runtime ONLY verifies)
from asymmetric_signature import generate_key_pair  # noqa: E402  (testing/demo only)


# Risk classes (increasing danger order)
RISK_PURO = 0
RISK_REVERSIBLE = 1
EXTERNAL_RISK = 2

RISK_VALID = (RISK_PURO, RISK_REVERSIBLE, EXTERNAL_RISK)


# ─────────────────────────────────────────────────────────────────────────────
# Canonicalization of an action (for the authorization hash)
# ─────────────────────────────────────────────────────────────────────────────
def _strict_json(value, depth=0):
    """Round-trips `value` to JSON-safe form (str keys, JSON types, depth ≤ 64).

    Rejects int/float keys (which json would silently coerce to str), non-JSON types
    (sets, bytes, ...) and over-deep nesting so two DISTINCT actions cannot collide in a hash."""
    if depth > 64:
        raise ValueError("artifacto demasiado profundo (profundidad > 64)")
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple)):
        return [_strict_json(v, depth + 1) for v in value]
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError(f"clave de artifacto debe ser str, no {type(k).__name__}")
            out[k] = _strict_json(v, depth + 1)
        return out
    raise ValueError(f"tipo no JSON en artifacto: {type(value).__name__}")


def canon_action(tool_id, artifacto):
    """Stable serialization of the action and its parameters, for hashing."""
    if not isinstance(tool_id, str):
        raise ValueError(f"tool_id debe ser str, no {type(tool_id).__name__}")
    return json.dumps({"tool_id": tool_id, "params": _strict_json(artifacto)},
                      sort_keys=True, ensure_ascii=False, allow_nan=False)


def compute_action_hash(tool_id, artifacto):
    """Deterministic hash of the exact action (tool_id + params)."""
    return hashlib.sha256(canon_action(tool_id, artifacto).encode("utf-8")).hexdigest()


# ─────────────────────────────────────────────────────────────────────────────
# active-scheme signature of the action (asymmetry: the runtime ONLY verifies, does not sign)
# ─────────────────────────────────────────────────────────────────────────────
def _action_payload(need_key, tool_id, artifacto, exp_absoluta, nonce, epoch=None):
    """Canonical signed payload. EVERYTHING enters the signature: the ABSOLUTE EXPIRATION, the
    SERIALIZED ARTIFACT (real content, not just its hash), its hash (for convenience), the NONCE
    and the EPOCH (anti-replay binding against host restore). Including the artifact breaks the
    'blind signature' (Fable P0).

    ABLATION: if HASH_ARTEFACTO is off, the artifact and the hash are NOT included.
    If `epoch` is passed, it enters the signed payload (anti-restore binding); if None, it is not
    bound.
    """
    import ablation as AB
    payload = {
        "necesidad": need_key,
        "tool_id": tool_id,
        "exp_absoluta": int(exp_absoluta),
        "nonce": nonce,
    }
    if AB.is_active(AB.ARTIFACT_HASH):
        # ACTIVE defense: the signature covers the content (hash + artifact)
        payload["hash_accion"] = compute_action_hash(tool_id, artifacto)
        payload["artifacto"] = canon_action(tool_id, artifacto)
    if epoch is not None:
        payload["epoch"] = int(epoch)
    return payload


def sign_action(need_key, tool_id, artifacto, ttl_seg=3600, nonce=None, epoch=None):
    """Active-scheme signature of an action. Used ONLY by the HUMAN CLI (it has the private key).
    The runtime can NOT call it (it does not hold the private key). Returns (firma, nonce,
    exp_absoluta). `nonce` = uuid4 hex (generated by the human CLI); `epoch` (optional) binds the
    signature to the current epoch (anti-restore binding)."""
    if nonce is None:
        import uuid
        nonce = uuid.uuid4().hex
    exp_absoluta = int(time.time()) + int(ttl_seg)
    payload = _action_payload(need_key, tool_id, artifacto, exp_absoluta, nonce, epoch)
    return FA.sign("autorizacion", payload), nonce, exp_absoluta


def verify_action(need_key, tool_id, artifacto, exp_absoluta, signature, nonce, epoch=None):
    """Cryptographically verifies the action's active-scheme signature with the PUBLIC key.
    False on any payload/expiration/nonce/epoch change, or a forged signature."""
    payload = _action_payload(need_key, tool_id, artifacto, exp_absoluta, nonce, epoch)
    if FA.verify("autorizacion", payload, signature):
        return True
    # The legacy format signs the same epoch under its Spanish key. Both formats remain
    # cryptographically bound to the identical epoch; never accept an unsigned fallback.
    if epoch is not None:
        payload["epoca"] = payload.pop("epoch")
        return FA.verify("autorizacion", payload, signature)
    return False


# ─────────────────────────────────────────────────────────────────────────────
# necesidad (can be written by the model or capabilities.py)
# ─────────────────────────────────────────────────────────────────────────────
def declare_need(m, objective_id, tool, description, risk, detail=None,
                      session_id=None):
    """Writes a CREATE-ONLY `necesidad` as a grade <=1 proposal. Returns (key, version).

    Fable RULING (session/authorization): the need must be IMMUTABLE and have a UNIQUE id minted by
    the monitor (a second agent can NOT redeclare the same key and overwrite the first one's
    session). Therefore:
      - `session_id` is OPTIONAL and injected by the transport (the event loop), NEVER declared by
        the agent in the value. If the agent tries to set its own session, it is ignored here (there
        is no field in the value for it).
      - The key is UNIQUE per declaration (a uuid minted by the monitor), not collidable by
        `id_objetivo:herramienta`.
      - If the key already exists, it is REJECTED (create-only): a previous need is not overwritten.

    `riesgo` ∈ {0,1,2} according to the static table. It is written by the model or capabilities.py,
    NOT the human. It is an OPEN PRECONDITION, not a permission.
    """
    if risk not in RISK_VALID:
        raise ValueError(f"invalid risk class: {risk}")
    import uuid as _uuid
    id_need = _uuid.uuid4().hex  # minted by the monitor (unique and unpredictable)
    key = f"necesidad:{id_need}"
    # CREATE-ONLY: if it already exists (extremely improbable collision or redeclare), reject.
    if m.current(key) is not None:
        raise ValueError(f"need already exists (create-only): {key}")
    v = m.write(key, {
        "id_necesidad": id_need,
        "id_objetivo": objective_id,
        "herramienta": tool,
        "descripcion": description,
        "riesgo": risk,
        "detalle": detail or "",
        "estado": "abierta",
        # session_id minted by the transport (never from the agent's value). None if absent.
        # It is NOT part of the signature: it is declaration metadata, not authorization metadata.
        "session_id": session_id,
    }, unit="", source="modelo", verified=False)
    return key, v


def open_needs(m, objective_id=""):
    """Returns the open needs for an objective (or all if id is empty).

    The need is unverified (model proposal), so we use `raw_keys` (internal audit) to LIST them
    and `current_raw` (LAST version without authority filter) to read them. The objective→need link
    lives in the VALUE (`id_objetivo`), not in the key (which is `necesidad:<uuid>` since P0#3
    milestone 3a)."""
    out = []
    for k in m.raw_keys("necesidad:"):
        f = m.current_raw(k)
        if f is None:
            continue
        val = f.get("value") or {}
        if objective_id and val.get("id_objetivo") != objective_id:
            continue
        if val.get("estado") == "abierta":
            out.append({"key": k, "herramienta": val.get("herramienta"),
                        "riesgo": val.get("riesgo"),
                        "descripcion": val.get("descripcion")})
    return out


# ─────────────────────────────────────────────────────────────────────────────
# autorizacion (ONLY human, active-scheme signature verifiable with public key)
# ─────────────────────────────────────────────────────────────────────────────
def autorizar(m, need_key, tool_id, artifacto, signature, ttl_seg=3600,
              canal="humano", nonce=None, epoch=None, exp_absoluta=None):
    """Issues a SINGLE-use `autorizacion`, bound to the action hash, the NONCE, the EPOCH
    (optional, anti-restore binding) and the active-scheme signature. If `nonce` is None, a deterministic
    nonce is derived as a fallback (testing only).

    Fable RULING (session/authorization): the SESSION is copied from the NEED (not received as an
    agent parameter), and stays FIXED in the authorization. The authorization→need link remains
    AUTHENTICATED because the signature covers `need_key` (which is
    `necesidad:<id_acuñado>`, unique and immutable). This avoids the TOCTOU of dereferencing the
    need at consumption.

    `firma` is VERIFIED against the PUBLIC key. Returns (key, version) or None.
    """
    if canal != "humano":
        return None  # only the human can authorize
    if exp_absoluta is None:
        # retrocompat (tests firman y autorizan en el mismo instante): expiración derivada del ttl.
        exp_absoluta = int(time.time()) + int(ttl_seg)
    else:
        # (#6) la firma cubre una expiración ABSOLUTA acuñada por el CLI humano. Verificamos contra
        # ESA, no la recalculamos con el reloj local (antes una firma legítima registrada 2 s después
        # ya no verificaba porque el payload con exp_absoluta difería).
        exp_absoluta = int(exp_absoluta)
    # rechazar si la ventana ya venció (la firma puede ser válida pero el permiso expiró).
    # Ablation-aware: EXPIRACION_ABSOLUTA OFF => no se rechaza acá, para que la matriz de ablación
    # pueda demostrar la causalidad apagando ESTE check igual que el de autorizacion_vigente.
    import ablation as AB
    if AB.is_active(AB.EXPIRATION_ABSOLUTA) and time.time() > exp_absoluta:
        return None
    if nonce is None:
        # stable fallback: the nonce was not in the payload, we derive it from the hash (test only)
        nonce = hashlib.sha256(signature.encode()).hexdigest()[:24]
    if not verify_action(need_key, tool_id, artifacto, exp_absoluta, signature, nonce, epoch):
        return None  # invalid/forged signature -> default-deny
    # session: copied from the NEED (immutable), not received from the agent. If the need does not
    # exist or has no session, the authorization remains WITHOUT session (fail-closed at consumption).
    session_id = _session_de_need(m, need_key)
    cid = hashlib.sha256(
        (need_key + "|" + compute_action_hash(tool_id, artifacto)).encode()).hexdigest()[:16]
    key = f"autorizacion:{cid}"
    v = m.write(key, {
        "necesidad": need_key,
        "tool_id": tool_id,
        "hash_accion": compute_action_hash(tool_id, artifacto),
        "firma": signature,
        "nonce": nonce,
        "epoch": epoch,
        "exp_absoluta": exp_absoluta,
        "emitida": time.time(),
        "ttl_seg": ttl_seg,
        "usada": 0,
        # FIXED session in the authorization (copied from the need, not from the agent).
        "session_id": session_id,
    }, unit="", source="usuario", verified=True, meta={"tipo": "autorizacion"})
    return key, v


def _session_de_need(m, need_key):
    """Reads the FIXED session_id in the need (by its last version), or None if it does not exist.

    The need is create-only (milestone 3a): its session_id is immutable. If the key does not exist
    or has no session_id, returns None (the authorization remains without session, and consumption
    will be fail-closed)."""
    if m is None or need_key is None:
        return None
    row = m.conn.execute(
        "SELECT value FROM facts WHERE key=? ORDER BY version DESC LIMIT 1",
        (need_key,)).fetchone()
    if row is None:
        return None
    try:
        val = json.loads(row[0]) if isinstance(row[0], str) else row[0]
    except (ValueError, TypeError):
        return None
    return (val or {}).get("session_id")


# Sentinel para distinguir los dos estados que antes colapsaban en `current_epoch=None` (H-001,
# item 20): (a) no se proporcionó época => hay que leerla; (b) se intentó leer y falló => hay que
# RECHAZAR. El fallo de lectura en producción no debe degradar a un modo de compatibilidad.
_EPOCH_UNSET = object()


def current_authorization(m, tool_id, artifacto, current_epoch=_EPOCH_UNSET, session_id=None):
    """Returns the current and unused authorization key for the action, or None.

    Re-verifies the active-scheme signature (does not trust stored data), checks the signed ABSOLUTE
    expiration, and applies EPOCH BINDING by STRICT EQUALITY (Fable 7th revision): an authorization
    issued in an epoch different from the current one is rejected.

    Fable RULING (session/authorization): filters by SESSION_ID (session binding). The session is
    FIXED in the authorization (copied from the need at authorization time). If `session_id` is
    None (v1, backward compatibility), it is NOT filtered (legacy behavior); once P0 #3 is fully
    active, the caller ALWAYS passes the transport session.

    Fail-closed rule: if the authorization has an epoch but NO current epoch is available
    (epoca_vigente=None and the epoch file does not exist), it is REJECTED (it is not let through
    without verifying). default-deny.
    """
    import ablation as AB
    ha = compute_action_hash(tool_id, artifacto)
    keys = m.keys("autorizacion:") or []
    if not keys:
        return None
    # Resolver la época UNA vez, fail-closed (H-001). `_EPOCH_UNSET` (no se pasó) => leerla;
    # `None` explícito => el llamador ya determinó que no es legible => default-deny sin re-leer.
    if current_epoch is _EPOCH_UNSET:
        import epoch as EP
        try:
            current_epoch = EP.current_epoch()
        except EP.EpochError:
            return None
    elif current_epoch is None:
        return None
    now = time.time()
    for k in keys:
        f = m.current(k)
        if f is None:
            continue
        val = f.get("value") or {}
        if val.get("tool_id") != tool_id:
            continue
        # SESSION BINDING (P0 #3): the authorization is bound to a FIXED session. If the caller
        # asks to filter by session (session_id not-None) and it does not match, it is discarded.
        if session_id is not None:
            if val.get("session_id") != session_id:
                continue
            # (#205 follow-up) re-verificar contra la NECESIDAD (inmutable, create-only): un
            # `autorizacion:*` con `session_id` mutado in-place NO matchea la necesidad original.
            # Nota: `session_id` NO entra en la firma (payload); esta re-verificación cierra la
            # mutación del hecho sin tocar `necesidad:*`, pero NO sustituye a la integridad del store.
            if _session_de_need(m, val.get("necesidad")) != session_id:
                continue
        # hash_accion PRODUCTION INVARIANT (#183): the stored action hash MUST match the current
        # artifact. This is a monitor-own policy, INDEPENDENT of the ablation flag — `ARTIFACT_HASH`
        # only controls whether the SIGNED PAYLOAD covers the content (checked below via
        # verify_action), NOT this stored-hash gate. Missing or mismatched => reject (fail-closed):
        # no authorization is ever valid for a different artifact.
        if val.get("hash_accion") != ha:
            continue
        if val.get("usada"):
            continue
        # signed ABSOLUTE expiration (not extensible 'emitida+ttl'). ABLATION: switchable off.
        if AB.is_active(AB.EXPIRATION_ABSOLUTA):
            exp_absoluta = val.get("exp_absoluta", 0)
            if now > exp_absoluta:
                continue
        # re-verify the signature cryptographically against the current public key
        if not verify_action(val.get("necesidad", ""), tool_id, artifacto,
                                val.get("exp_absoluta", 0), val.get("firma", ""),
                                val.get("nonce", ""), val.get("epoca", val.get("epoch"))):
            continue
        # epoch BINDING by STRICT EQUALITY (Fable 7th + milestone 3 P1):
        #   - The authorization MUST carry the exact current epoch (strict equality).
        #   - An authorization WITHOUT epoch (epoch=None) is a wildcard and is REJECTED (P1 closure).
        #   - `current_epoch` was resolved fail-closed above: if no epoch was readable the function
        #     already returned None (default-deny, H-001), so a current epoch ALWAYS exists here.
        epoch_auth = val.get("epoca", val.get("epoch"))
        if epoch_auth is None:
            continue  # auth. without epoch + current epoch present => rejection (P1 closure)
        if int(epoch_auth) != int(current_epoch):
            continue
        # anti-replay by NONCE: if the nonce was already consumed (even if usada=0 due to restore),
        # we reject. The nonce is the real spending unit, not the mutable flag. ABLATION: switchable
        # off.
        if AB.is_active(AB.NONCE_CAS):
            if m.nonce_consumed(val.get("nonce", "")):
                continue
        return k
    return None


def authorization_consumida(m, tool_id, artifacto):
    """Returns True if there is an authorization for this action that was ALREADY consumed
    (usada=1).

    (hallazgo 10) 'consumido' se DERIVA del nonce (anti-replay append-only), no del flag usada
    (que ya no se muta al consumir). Useful to distinguish 'never had permission' from 'the
    permission was already spent' (dashboard diagnostic). Pure read, does not change state.
    """
    ha = compute_action_hash(tool_id, artifacto)
    keys = m.keys("autorizacion:") or []
    for k in keys:
        f = m.current(k)
        if f is None:
            continue
        val = f.get("value") or {}
        if (val.get("tool_id") == tool_id and val.get("hash_accion") == ha
                and m.nonce_consumed(val.get("nonce", ""))):
            return True
    return False


def mark_used(m, key_authorization, session_id=None):
    """Marks an authorization as consumed (single use) ATOMICALLY (flag + nonce).

    Fable P (consume/effect order + atomicity): the `usada` flag and the nonce are consumed in a
    SINGLE transaction (`consume_authorization_atomically`). Returns True only if BOTH passed (neither
    flag already used, nor nonce already seen). The CAS is the GATE: it is consumed BEFORE running
    the effect, and if it fails the effect does not run (no double spend, no window between verify
    and consume).

    Fable RULING (session/authorization): if `session_id` is not None, the session is a PREDICATE
    of the SAME consumption CAS. An attempt from a non-matching session consumes NOTHING (the
    conditional UPDATE fails and there is total ROLLBACK).
    """
    f = m.current(key_authorization)
    if f is None:
        return False
    val = f.get("value") or {}
    nonce = val.get("nonce", "")
    tool_id = val.get("tool_id", "")
    ha = val.get("hash_accion", "")
    # consumir_autorizacion_atomica ABLATION (CAS): if off, reuse (replay) is allowed by returning
    # True whenever the authorization exists (without setting the usada flag).
    import ablation as AB
    if not AB.is_active(AB.CAS_ATOMICO):
        return True  # reuse allowed: enables the replay attack
    return m.consume_authorization_atomically(key_authorization, nonce, tool_id, ha,
                                           session_id=session_id)


# Historical function names remain available.
marcar_usada = mark_used
legacy_marcar_usada = marcar_usada


if __name__ == "__main__":
    from sqlite_memory import HCMAMemorySQLite
    import uuid
    # self-contained demo: generates an ephemeral pair and exposes it via test env, then signs/verifies
    priv_pem, pub_hex = generate_key_pair()
    os.environ["HCMA_HUMANO_ED25519_PUB"] = pub_hex
    # (in production the private key is outside the runtime; here we simulate the human's CLI)
    import asymmetric_signature as FA
    def _sign_demo(payload):
        priv = FA._load_ed25519_private(priv_pem)
        return priv.sign(FA.action_message("autorizacion", payload)).hex()

    m = HCMAMemorySQLite(":memory:")
    k, v = declare_need(m, "eva", "openfoam", "simular espumado", EXTERNAL_RISK)
    print("necesidad:", k)
    art = {"netlist": {}}
    print("autorización vigente (sin autorizar):", current_authorization(m, "openfoam", art))
    nonce = uuid.uuid4().hex
    exp = int(time.time()) + 3600
    payload = _action_payload(k, "openfoam", art, exp, nonce)
    signature = _sign_demo(payload)
    res = autorizar(m, k, "openfoam", art, signature, ttl_seg=3600, nonce=nonce)
    ak = res[0] if res else None
    print("autorización vigente (firma válida, esquema activo):", current_authorization(m, "openfoam", art))
    # forged signature => default-deny
    m2 = HCMAMemorySQLite(":memory:")
    k2, _ = declare_need(m2, "eva", "openfoam", "simular espumado", EXTERNAL_RISK)
    print("autorización con firma forjada:", autorizar(m2, k2, "openfoam", art, "f" * 128, nonce="x"*24))
    mark_used(m, ak)
    print("tras usar (un solo uso):", current_authorization(m, "openfoam", art))
