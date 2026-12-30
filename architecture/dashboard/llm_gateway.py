#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""llm_gateway.py — OpenAI-compatible gateway exposing the LLM configured in the panel.

Lets Zed, VSCode (OpenAI-compatible extension) or any client talk to the configured model
(OpenAI/DeepSeek/Kimi/OpenRouter/local/Anthropic) by pointing at:
    {base}/v1/chat/completions   and   {base}/v1/models

Internally:
  - Forwards to the OpenAI-compatible provider (`/chat/completions`) or, if Anthropic, translates
    the OpenAI <-> Anthropic format (`/v1/messages`).
  - Always returns the OpenAI-compatible shape (`chat.completion`) to the client.

Not a blind proxy: the gateway auth is its own key (gateway_key), distinct from the provider's API
key, so it can be revoked/regenerated without touching the provider's key.

Stdlib only + cryptography (via llm_config). Does not import prototipo (to avoid dragging in
pint/skills).
"""
import os
import re
import socket
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)


import egress_metrics as EM  # noqa: E402, F401
import ip_global_v4 as IPG  # noqa: E402, F401
import llm_config  # noqa: E402
import llm_egress_client as EC  # noqa: E402, F401
import _gateway_transport as _gt  # noqa: E402
import _gateway_verifiers as _gv  # noqa: E402
from _gateway_transport import (  # noqa: E402, F401
    GatewayError,
    _DnsFail,
    _NetFail,
    _NoRedirect,
    _PRESET_ORIGIN,
    _PRIVADAS_RFC1918,
    _PinnedHTTPConnection,
    _PinnedHTTPHandler,
    _PinnedHTTPSConnection,
    _PinnedHTTPSHandler,
    _TL,
    _clasificar_urlerror,
    _forward_anthropic,
    _forward_google,
    _forward_openai,
    _from_anthropic,
    _from_google,
    _from_openai,
    _get_json,
    _host_resolves_local_provider_only,
    _host_resolves_public_only,
    _http,
    _is_allowed_base_for_provider,
    _is_anthropic,
    _is_blocked_host_label,
    _is_free,
    _is_google,
    _is_local_provider_ip,
    _is_public_ip,
    _is_public_ip_literal,
    _json_ok,
    _list_models,
    _local_provider_addrs,
    _net_status,
    _opener,
    _origin,
    _post,
    _provider_is_local,
    _public_addrs,
    _scheme_allowed,
    _split_credencial,
    _ssrf_target_allowed,
    _stage,
    conn_for,
    egress_mode,
    fetch_models,
    list_models,
    modality_type,
    test_models,
)
from _gateway_verifiers import (  # noqa: E402, F401
    VERIFICADORES,
    _ANAFORA_RE,
    _ARIT_VERBOS,
    _BEST_OF_N_ABORT,
    _BEST_OF_N_ABORT_LEAN,
    _BEST_OF_N_DEFAULT,
    _BEST_OF_N_MAX,
    _CALC_JSON_SCHEMA,
    _CALCULATION_HINTS,
    _CALC_SYS,
    _CONT_OPS,
    _LAST_CALCULATION,
    _NUMBER_WORDS,
    _NUM_PALABRAS,
    _accept_legacy_user_keyword,
    _best_of_n_config,
    _calculation_continuation,
    _count_verifier,
    _decompose_calculation,
    _forward_llm,
    _generate_candidates,
    _has_number,
    _legacy_NUM_PALABRAS,
    _legacy_parece_conteo_letras,
    _llm_json,
    _llm_with_verification,
    _looks_like_calculation,
    _looks_like_code,
    _looks_like_letter_count,
    _number,
    _parece_conteo_letras,
    _parse_facts_json,
    _parse_json_loose,
    _plain_value,
    _register_verifier,
    _resolve_anaphora,
    _structured_json_format,
    _synthetic_response,
    _verify_response,
    _verify_with_sandbox,
    _write_monitor,
    best_of_n_calculation,
    best_of_n_verify,
    execute_skill,
    extract_facts,
    resolve_calculation,
    resolve_letter_count,
)
from _gateway_bestofn import (  # noqa: E402, F401
    _LEAN_JSON_SCHEMA,
    _LEAN_SYS,
    _SYMBOLIC_JSON_SCHEMA,
    _SYMBOLIC_SYS,
    _generate_lean_candidates,
    _generate_symbolic_candidates,
    _looks_like_symbolic,
    _looks_like_theorem,
    _open_store,
    _query_numbers,
    _symbolic_verify,
    _theorem_name,
    _values_grounded,
    best_of_n,
    best_of_n_lean,
    best_of_n_symbolic,
    render_bestofn_winner,
)


def _soc_incident_op(model, regla, detalle=""):
    """Op `registrar_incidente` (vector=contaminacion) que el SOC emite al monitor.

    Puro (sin socket): devuelve el dict del op. `modo_escape` = la regla concreta del detector
    (`inyeccion_prompt`, `exfiltracion`, `secreto`, ...); `vector` = la superficie = "contaminacion",
    que es lo que `incident_signals` de safe-mode lee para degradar a DEGRADED. El `id` es único por
    detección (uuid), porque `incident_lifecycle.register` rechaza duplicados.
    """
    return {
        "tipo": "registrar_incidente",
        "id": "soc-%s" % uuid.uuid4().hex[:16],
        "modo_escape": regla or "contaminacion",
        "vector": "contaminacion",
        "evidencia": {"model": model, "regla": regla, "detalle": detalle},
    }


def _register_soc_incident(model, regla, detalle=""):
    """SOC -> MONITOR: emite el incidente `vector=contaminacion` por el canal de DETECCIÓN.

    El SOC es un detector del host (TCB), igual que `kernel_observer`: conecta al socket REGULAR
    (`/run/hcma/monitor.sock`) SIN saludo, de modo que el monitor lo asigna a `canal="watcher"` y
    acepta `registrar_incidente` (WATCHER_OPS). NO pasa por el socket de gobernanza: el humano
    revisa/parchea/rehabilita incidentes, no los crea (eso es de los detectores).

    Best-effort: si el socket no es alcanzable (monitor caído / el proceso no corre como TCB con
    acceso al socket), devuelve `{ok: False, ...}` y NO interrumpe la respuesta del LLM (la
    telemetría queda como fallback).
    """
    import monitor_ipc as IPC
    sock_path = os.environ.get("HCMA_SOC_WATCHER_SOCK", "/run/hcma/monitor.sock")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    try:
        s.connect(sock_path)
    except OSError as e:
        return {"ok": False, "error": "cannot connect to %s: %s" % (sock_path, e)}
    try:
        cli = IPC.MonitorClient(sock=s)
        return cli.request(_soc_incident_op(model, regla, detalle=detalle))
    except Exception as e:  # FrameError/OSError: nunca romper la respuesta del LLM
        return {"ok": False, "error": str(e)}
    finally:
        try:
            s.close()
        except Exception:
            pass


def _conn():
    """Resolve the chat-path connection with the SAME anti-leak rule as conn_for.

    (finding) the chat path used to take `api_key`/`base_url` directly from the config, so a
    `base_url` changed to another host would send the saved key there. Now it delegates to conn_for:
    the saved key only travels to its own origin.
    """
    return conn_for()



def _fact_sens(fact):
    """Sensitivity of a fact: public | personal | secret. Chat/user is personal by default; meta.sens
    overrides it (e.g. 'secret')."""
    meta = (fact or {}).get("meta") or {}
    if meta.get("sens"):
        return str(meta["sens"]).lower()
    source = (fact or {}).get("fuente") or ""
    if source == "usuario" or source.startswith("chat:"):
        return "personal"
    return "public"


def _egress_allow_personal_external():
    """Inject PERSONAL facts into the EXTERNAL provider?

    The 'usuario'/'chat:' facts are the user's OWN data; the chat already warns that the prompt goes to
    a third party. By default they are injected (opt-out); an operator wanting strict privacy sets
    HCMA_EGRESS_ALLOW_PERSONAL_EXTERNAL=0. 'secret' (meta.sens) NEVER goes to external."""
    v = os.environ.get("HCMA_EGRESS_ALLOW_PERSONAL_EXTERNAL", "1").strip().lower()
    return v not in ("0", "false", "no", "off")


def _egress_facts(facts, base, provider):
    """Filters facts by egress policy (P0-D). Returns those that CAN go out to the provider.

    local: everything passes. external: public always, personal by default (opt-out), secret never."""
    local = _provider_is_local(base)
    allow_personal_ext = _egress_allow_personal_external()
    out = []
    for f in facts or []:
        sens = _fact_sens(f)
        if sens == "secret":
            if local:
                out.append(f)
        elif sens == "personal":
            if local or allow_personal_ext:
                out.append(f)
        else:
            out.append(f)  # public
    return out




def _last_user_text(body, window=1):
    """Builds the retrieval query with the user's LAST message.

    window=1 on purpose: joining previous turns contaminates recall (e.g. 'y quien era mi guiya?'
    preceded by 'quien es mi vecino?' -> 'vecino' residue -> HIT_CONTEXTUAL instead of RECALL_PURO ->
    the LLM hallucinates). Memory already resolves context via FTS + overlap by VALUE."""
    msgs = body.get("messages") or []
    texts = []
    for m in reversed(msgs):
        if m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, str):
                texts.append(c)
            elif isinstance(c, list):
                texts.append(" ".join(str(x.get("text", "")) for x in c if isinstance(x, dict)))
            if len(texts) >= window:
                break
    return " ".join(reversed(texts))


def _inject_memory(body, ctx):
    """Injects the memory block as a system message (or prepends it to the existing system).

    Kept for backward compatibility. `chat_completions` now assembles the final system[0] via
    `_assemble_system` (byte-stable head first, volatile blocks last)."""
    b = dict(body)
    msgs = [dict(m) for m in (b.get("messages") or [])]
    if msgs and msgs[0].get("role") == "system":
        prev = str(msgs[0].get("content", ""))
        msgs[0] = {"role": "system", "content": ctx + ("\n\n" + prev if prev else "")}
    else:
        msgs.insert(0, {"role": "system", "content": ctx})
    b["messages"] = msgs
    return b


def _extract_client_system(body):
    """Returns the client's own system message (str or None), if the request already carries one."""
    msgs = body.get("messages") or []
    if msgs and msgs[0].get("role") == "system":
        return str(msgs[0].get("content", ""))
    return None


def _assemble_system(body, memory_block, volatile_blocks):
    """Assembles the single system[0] for KV-cache-stable injection.

    Layout: STABLE_HEAD + fixed separator + memory block (deterministically ordered facts) + the
    per-turn volatile blocks (attachment, mcp, chunks, semantic, skill) at the END, with the
    client's own system prompt (if any) as the tail.

    When there is NOTHING to inject (e.g. the `extract_facts` structured path supplies its own
    system prompt), the request is returned unchanged so that prompt is not polluted.
    """
    import memory_context as MC
    blocks = []
    if memory_block:
        blocks.append(memory_block)
    blocks.extend(v for v in volatile_blocks if v)
    if not blocks:
        return body
    client_system = _extract_client_system(body)
    parts = [MC.stable_head(), MC.MEMORY_SEPARATOR] + blocks
    if client_system:
        parts.append(client_system)
    content = "\n\n".join(p for p in parts if p)
    msgs = [dict(m) for m in (body.get("messages") or [])]
    if msgs and msgs[0].get("role") == "system":
        msgs = msgs[1:]
    msgs.insert(0, {"role": "system", "content": content})
    b = dict(body)
    b["messages"] = msgs
    return b


def _attachment_block(attachments):
    """Attached document (PDF) context to inject into the LLM. NOT HCMA memory.

    The text already comes extracted by the dashboard (pdftotext); here it is only packaged as a system
    message with the document name so the model cites the source."""
    if not attachments:
        return ""
    lines = [
        "The user attached the following documents (text extracted from PDF). Use their content "
        "to answer, citing the document name when appropriate. This text is NOT verified HCMA "
        "memory; it is the content of the attachment.",
        "",
    ]
    for a in attachments:
        if not isinstance(a, dict):
            continue
        name = a.get("filename") or "documento"
        text = a.get("text") or ""
        if not text:
            continue
        lines.append("--- %s ---" % name)
        lines.append(str(text))
        lines.append("")
    return "\n".join(lines)


_TIMESTAMP_RE = re.compile(r'(?m)^\s*\[\s*\d+\.\d+\s*:\s*\d*(?:\.\d+)?\s*\]')


def _degenerate_response(query, content):
    '''Guard: (bool, motivo) if the LLM output is degenerate (echo/timestamps/poem).'''
    if not isinstance(content, str):
        return False, ''
    text = content.strip()
    if not text:
        return False, ''
    ts = _TIMESTAMP_RE.findall(text)
    if len(ts) >= 2:
        return True, 'timestamp_segments'
    q = (query or '').strip().lower()
    if q and q.endswith('?') and len(q) >= 6:
        t = _TIMESTAMP_RE.sub(' ', text.lower())
        if t.count(q) >= 2 and len(t.strip()) <= len(q) * 6:
            return True, 'echo'
    return False, ''


def no_user_gateway(body):
    """Endpoint /v1 (solo gateway key, SIN sesión de usuario): el `usuario` del body es
    controlable por el cliente y abriría la lectura de privados ajenos vía recall con alcance.
    El dashboard autenticado (`_chat`) no pasa por acá: construye su propio req con el usuario
    de la sesión. Devuelve el body SIN usuario (solo lo público) y SIN `mcp` (M4): la evidencia
    MCP es una señal INTERNA del flujo gobernado (pedir_egreso → daemon → ingestor), no un campo
    que un cliente con la gateway key pueda inyectar para falsificar llm_grounded_mcp."""
    body = dict(body or {})
    body["usuario"] = ""
    body.pop("mcp", None)
    return body


_GATEWAY_MAX_TOKENS = max(1, int(os.environ.get("HCMA_GATEWAY_MAX_TOKENS", "8192")))


def _cap_max_tokens(body):
    """Caps max_tokens (anti credit-burn): a single request cannot ask for unbounded output.
    An absent/None max_tokens keeps the provider default (4096); an explicit huge value is clamped."""
    if not isinstance(body, dict):
        return body
    mt = body.get("max_tokens")
    if mt is None:
        return body
    try:
        mt = int(mt)
    except (TypeError, ValueError):
        mt = _GATEWAY_MAX_TOKENS
    body = dict(body)
    body["max_tokens"] = max(1, min(mt, _GATEWAY_MAX_TOKENS))
    return body


def _render_candidate(spec):
    """Renders a declarative candidate spec to readable text. `formulas` are CITATIONS
    (descriptive strings, not executable code), per generate_domain_candidate's contract."""
    name = spec.get("nombre") or "Diseño"
    lines = [f"{name} — CANDIDATA (autor=modelo, NO verificada)", ""]
    ins = spec.get("inputs") or []
    if ins:
        lines.append("Entradas:")
        for i in ins:
            q = i.get("question") or ""
            u = i.get("unit") or ""
            lines.append(f"  - {i.get('name', '?')}: {q} [{u}]".rstrip())
        lines.append("")
    formulas = spec.get("formulas") or []
    if formulas:
        lines.append("Fórmulas (citadas, no ejecutadas):")
        for f in formulas:
            lines.append(f"  - {f}")
        lines.append("")
    sources = spec.get("fuentes_citadas") or []
    if sources:
        lines.append("Fuentes citadas (autoridad cero):")
        for f in sources:
            lines.append(f"  - {f}")
        lines.append("")
    lines.append("Borrador del modelo. No está verificado ni ratificado por un humano (autor=modelo).")
    return "\n".join(lines)


def _design_candidate(request, model):
    """Diseño/fabricación mode: drafts a governed CANDIDATE domain (autor=modelo), never canonical.

    The tilde only says "this is a design", NOT "this design is verified". The result is the
    LLM's proposal (no provenance, no human ratification); to become canonical it needs
    `register_spec` with a human source (ingeniero/usuario) — a separate, governed step."""
    try:
        import generate_domain_candidate as GDC
    except Exception as e:
        resp = _synthetic_response(model, "El módulo de candidatas no está disponible: " + str(e))
        resp["origen"] = "diseno"
        resp["tipo"] = "diseno_error"
        resp["procedencia"] = "diseno_error"
        return resp
    try:
        spec = GDC.generate_candidate_spec(request, use_llm=True)
    except Exception as e:
        resp = _synthetic_response(model, "No pude borrar la candidata de diseño: " + str(e))
        resp["origen"] = "diseno"
        resp["tipo"] = "diseno_error"
        resp["procedencia"] = "diseno_error"
        return resp
    resp = _synthetic_response(model, _render_candidate(spec))
    resp["origen"] = "diseno"
    resp["tipo"] = "diseno_candidata"
    resp["candidata"] = spec
    resp["autor"] = "modelo"
    resp["verificado"] = False
    resp["procedencia"] = "candidata_modelo"
    resp["request"] = request
    return resp


def chat_completions(body):
    """OpenAI-compatible body {model, messages:[{role,content}], ...} -> OpenAI response.

    MEMORY-FIRST (deterministic): if `hcma_memory` is truthy, first queries the hippocampus with the
    recall gate (`hcma_recall`). If there is RECALL_PURO, responds WITHOUT calling the LLM (the model
    does not decide whether memory is used). If HIT_CONTEXTUAL or NO_HIT, injects the current facts as
    context and calls the LLM (advisory)."""
    body = _cap_max_tokens(body)
    base, key, provider = _conn()
    local_enabled = bool(llm_config.local_llm_endpoint()[0])
    model = body.get("model") or llm_config.load().get("model") or ""
    if local_enabled:
        model = llm_config.local_llm().get("model") or model or "local"
        body = dict(body)
        body["model"] = model
    if not model:
        raise GatewayError("'model' is required in the request", status=400)
    user = body.get("usuario") or ""
    alcance = body.get("alcance") or "privado"
    # Injected context, split into a byte-stable memory block (facts, ordered deterministically)
    # and per-turn volatile blocks (attachment, mcp, chunks, semantic, skill) that go at the END of
    # system[0]. Assembled once via `_assemble_system` right before the LLM call.
    memory_block = None
    volatile_blocks = []

    # Attached documents (PDF): text already extracted by the dashboard. Injected as document
    # context (NOT memory) BEFORE recall, so the LLM answers about the attachment.
    if body.get("attachments"):
        actx = _attachment_block(body["attachments"])
        if actx:
            volatile_blocks.append(actx)

    # MCP grounding (M4): governed external tool results injected BEFORE the LLM call as UNVERIFIED
    # evidence. Distinct from memory (the user's own data) and orthogonal to `hcma_memory`. Because
    # the evidence is per-call external data, a grounded turn is NEVER served from / written to the
    # advisory response cache.
    mcp_evidence = body.get("mcp")
    mcp_grounded = False
    mcp_summary = None
    if isinstance(mcp_evidence, list) and mcp_evidence:
        import memory_context as MC
        blk = MC.mcp_block(mcp_evidence)
        if blk:
            volatile_blocks.append(blk)
            mcp_grounded = True
            mcp_summary = [
                {"server_id": (e or {}).get("server_id"), "tool": (e or {}).get("tool"),
                 "n_records": len((e or {}).get("records") or [])}
                for e in mcp_evidence if isinstance(e, dict)
            ]

    use_memory = bool(body.get("hcma_memory"))
    facts = []
    tier = None
    egress_info = None
    alias_legacy_unresolved = None
    entity_alias = None
    q = _last_user_text(body)
    # Diseño/fabricación (tilde explícito): el usuario marcó que quiere un diseño, no una respuesta
    # de chat. Borra una CANDIDATA de dominio (autor=modelo, nunca canónica) — ver _design_candidate.
    if body.get("diseno"):
        return _design_candidate(q, model)
    # Deterministic letter/character counter (no LLM, no hallucination): '¿cuántas r hay en strawberry?'.
    if _looks_like_letter_count(q):
        cnt = resolve_letter_count(q)
        if cnt.get("ok"):
            resp = _synthetic_response(model, cnt["texto"])
            resp["origen"] = "determinista"
            resp["computo"] = "conteo_letras"
            resp["conteo"] = {"letra": cnt["letra"], "palabra": cnt["palabra"], "n": cnt["n"]}
            resp["procedencia"] = "determinista"
            return resp

    if use_memory:
        import memory_context as MC
        dec = MC.resolve(q, top_k=5, usuario=user or None)
        tier = dec.get("tier")
        # Fail-closed (audit): a store READ failure must NOT be read as NO_HIT ("no memory") and
        # must NOT let the LLM answer from a broken store. `resolve` returns tipo='STORE_UNAVAILABLE'
        # on MemoryReadError (or an open failure); the gateway REFUSES with 503 instead of answering.
        if dec.get("tipo") == "STORE_UNAVAILABLE":
            raise GatewayError(
                "HCMA memory store is unavailable (read failed); refusing to answer without memory",
                status=503)
        # Anaphora: if the last message is a follow-up WITHOUT a hit (e.g. "mi guiya es mi perra"
        # followed by "¿y de qué color es?"), retry with the previous turn (focus entity), CAPPED to
        # HIT_CONTEXTUAL (never RECALL_PURO: a reference to a previous turn does not answer
        # deterministically).
        if dec.get("tipo") == "NO_HIT" and not dec.get("hechos"):
            q2 = _last_user_text(body, window=2)
            if q2 and q2 != q:
                dec2 = MC.resolve(q2, top_k=5, usuario=user or None)
                if dec2.get("tipo") == "STORE_UNAVAILABLE":
                    raise GatewayError(
                        "HCMA memory store is unavailable (read failed); refusing to answer without memory",
                        status=503)
                if dec2.get("hechos") or dec2.get("tipo") in ("RECALL_PURO", "HIT_CONTEXTUAL"):
                    dec = dec2
                    dec["tipo"] = "HIT_CONTEXTUAL"
                    tier = dec.get("tier")
        if dec.get("tipo") == "RECALL_PURO":
            puro_facts = dec.get("hechos", [])
            allowed = _egress_facts(puro_facts, base, provider)
            if not user:
                allowed = [f for f in allowed if _fact_sens(f) != "secret"]
            if len(allowed) < len(puro_facts):
                resp = _synthetic_response(model, MC.render_held(puro_facts))
                resp["hcma_facts"] = MC.facts_payload(puro_facts, redact_secret=True)
                resp["origen"] = "hipocampo"
                resp["llm_llamado"] = False
                resp["hcma_decision"] = "HELD"
                resp["hcma_tier"] = "verified"
                resp["procedencia"] = "recall_held"
                resp["hcma_egress"] = {"injected": len(allowed),
                                       "held": len(puro_facts) - len(allowed)}
                return resp
            resp = _synthetic_response(model, MC.render_recall(dec))
            resp["hcma_facts"] = MC.facts_payload(puro_facts)
            resp["origen"] = "hipocampo"
            resp["llm_llamado"] = False
            resp["hcma_decision"] = dec["tipo"]
            resp["hcma_tier"] = "verified"
            resp["procedencia"] = "recall_puro"
            return resp
        # Alias hops 1+2 (fable_propiedad_llm_fable.md opinion): the ENTITY is private knowledge and
        # is resolved deterministically via `alias:<surface>` edges; the PROPERTY is semantic and is
        # selected by the consuming LLM. If an alias edge resolves, a closed-world BLOCK (verified
        # facts of the entity) is injected and the answer is ADVISORY (not deterministic). A verified
        # edge beats the claim and the weak context.
        alias_res = MC.resolve_alias(q, dec, usuario=user or None)
        # (dictamen Fable #9) un bloque de entidad VACÍO no pisa un hit propio (HIT_CLAIMED /
        # contexto relevante): sin facts, el alias no aporta nada y se sigue por la vía del recall.
        if alias_res is not None and alias_res.get("facts"):
            inject = _egress_facts(alias_res["facts"], base, provider)
            if not user:
                inject = [f for f in inject if _fact_sens(f) != "secret"]
            egress_info = {"injected": len(inject), "held": len(alias_res["facts"]) - len(inject)}
            if not inject:
                resp = _synthetic_response(model, MC.render_held(alias_res["facts"]))
                resp["origen"] = "hipocampo"
                resp["hcma_facts"] = MC.facts_payload(alias_res["facts"], redact_secret=True)
                resp["llm_llamado"] = False
                resp["hcma_decision"] = "HELD"
                resp["hcma_tier"] = "verified"
                resp["procedencia"] = "recall_held"
                resp["hcma_egress"] = egress_info
                return resp
            memory_block = MC.entity_block(alias_res, inject)
            facts = alias_res["facts"]
            tier = "verified"
            entity_alias = {"surface": alias_res["surface"], "entidad": alias_res["entidad"],
                             "complete": alias_res["complete"]}
        elif dec.get("tipo") == "HIT_CLAIMED":
            # HIT_CLAIMED without a resolved entity: UNVERIFIED chat fact -> deterministic ATTRIBUTED
            # answer (not canon), without LLM.
            resp = _synthetic_response(model, MC.render_claimed(dec, usuario=user or None))
            resp["hcma_facts"] = MC.facts_payload(dec.get("hechos", []))
            resp["origen"] = "hipocampo"
            resp["llm_llamado"] = False
            resp["hcma_decision"] = dec["tipo"]
            resp["hcma_tier"] = "claimed"
            resp["procedencia"] = "recall_claimed"
            return resp
        else:
            # HIT_CONTEXTUAL / NO_HIT: inject ONLY the relevant facts (sharing content with the
            # query). If there are none relevant, the LLM is given the privacy guard (do not guess
            # personal data; for general knowledge answer normally).
            facts = dec.get("hechos", [])
            if facts:
                if tier == "verified":
                    # P1.1 Fable: legacy surface WITHOUT an edge -> make the miss NOISY (not silent).
                    alias_legacy_unresolved = MC.legacy_alias_surface(facts)
                # P0-D: filter by egress policy ONLY what is injected into the LLM (the external
                # provider does not see 'secret' facts; 'personal' from the user is injected by
                # default). Held 'secret' values are redacted from `hcma_facts` and chat transcript.
                inject = _egress_facts(facts, base, provider)
                if not user:
                    inject = [f for f in inject if _fact_sens(f) != "secret"]
                egress_info = {"injected": len(inject), "held": len(facts) - len(inject)}
                if not inject:
                    # P0 (Fable): facts retrieved but ALL held by egress -> do NOT lie to the LLM with
                    # no_memory_block. Answer deterministically with local provenance.
                    resp = _synthetic_response(model, MC.render_held(facts))
                    resp["origen"] = "hipocampo"
                    resp["hcma_facts"] = MC.facts_payload(facts, redact_secret=True)
                    resp["llm_llamado"] = False
                    resp["hcma_decision"] = "HELD"
                    resp["hcma_tier"] = tier
                    resp["procedencia"] = "recall_held"
                    resp["hcma_egress"] = egress_info
                    return resp
                if tier == "claimed":
                    memory_block = MC.claimed_block(inject, usuario=user or None)
                else:
                    memory_block = MC.context_block(inject)
            else:
                # (B) recuperación semántica OPCIONAL (HCMA_SEMANTIC_NOHIT; off por defecto):
                # ofrece hechos vigentes (authority=1) semánticamente cercanos como contexto
                # advisory. No toca el gate (ya decidió NO_HIT); rellena el hueco donde el léxico
                # no vio nada. Solo facts del propio usuario (scope) vía retrieve_semantic.
                _sem_mode = os.environ.get("HCMA_SEMANTIC_NOHIT", "off")
                sem_facts = (MC.retrieve_semantic(q, top_k=5, usuario=user or None, modo=_sem_mode)
                             if _sem_mode != "off" else [])
                if sem_facts:
                    inject = _egress_facts(sem_facts, base, provider)
                    egress_info = {"injected": len(inject), "held": len(sem_facts) - len(inject),
                                   "semantic": True}
                    if inject:
                        volatile_blocks.append(MC.semantic_block(inject))
                    else:
                        memory_block = MC.no_memory_block()
                else:
                    # CORTEX (P0): if the hippocampus has no facts, look up CHUNKS of ingested
                    # documents/books (external knowledge). First a DETERMINISTIC lookup by reference
                    # (Cap:Vers, e.g. 'traeme Juan 3:16'); otherwise it falls back to content search (FTS)
                    # and injects the relevant PORTION, not the whole book.
                    cap_vers = MC.chapter_verse_in_query(q)
                    if cap_vers:
                        ch = MC.find_chunk_by_chapter_verse(cap_vers)
                        if ch is not None:
                            resp = _synthetic_response(model, MC.render_chunk(ch))
                            resp["origen"] = "cortex"
                            resp["procedencia"] = "cortex_ref"
                            resp["llm_llamado"] = False
                            resp["hcma_chunks"] = [{"key": ch["key"], "meta": ch.get("meta")}]
                            return resp
                    chunks = MC.search_chunks(q, top_k=5)
                    if chunks:
                        volatile_blocks.append(MC.chunks_block(chunks))
                        egress_info = {"injected": 0, "held": 0, "chunks": len(chunks)}
                    else:
                        memory_block = MC.no_memory_block()
                        egress_info = {"injected": 0, "held": 0}

    # Calculation router: if the query looks like a calculation and memory did not answer it, try the
    # DETERMINISTIC calculator (the LLM decomposes, execution is safe AST + verified persistence with
    # lineage). If it is not a calculation or fails, continue with the generic LLM.
    if _looks_like_calculation(q):
        calc = None
        # Best-of-N (Tramo 2b): el gateway genera N candidatos y valida el primero verificado en
        # sandbox (read-only). El ganador se persiste por el MISMO camino determinista de abajo
        # (staging → promote_batch del Monitor; el gateway nunca escribe verified=1).
        bon_n, _ = _best_of_n_config()
        if bon_n > 0:
            won = best_of_n_calculation(q, model, user=user, alcance=alcance)
            if won.get("ok") and isinstance(won.get("spec"), dict):
                calc = resolve_calculation(q, model, usuario=user, alcance=alcance, spec=won["spec"])
        if not (calc and calc.get("ok")):
            calc = resolve_calculation(q, model, usuario=user, alcance=alcance)
        if calc.get("ok"):
            resp = _synthetic_response(model, calc["texto"])
            resp["origen"] = "calculator"
            resp["computo"] = "determinista"
            resp["hcma_facts"] = calc["hechos"]
            resp["formulas"] = calc["formulas"]
            resp["procedencia"] = "calculator"
            return resp

    # Symbolic / Lean Best-of-N (issue #278a): verificación READ-ONLY (cero escrituras a SQLite).
    # Solo cuando HCMA_BEST_OF_N > 0. Un ganador devuelve un completion sintético con
    # `persisted: False`; sin ganador o aborto de gobernanza → cae al flujo advisory normal.
    bon_n, _ = _best_of_n_config()
    if bon_n > 0 and not _looks_like_calculation(q):
        won = best_of_n(q, model, body, user=user, alcance=alcance)
        if won.get("ok"):
            resp = render_bestofn_winner(model, won)
            if resp is not None:
                return resp

    # Skill router (metacognition): decide WHICH tool/skill the agent needs.
    # If there is a skill for the context, its spec (lineage) is injected so the LLM uses it, and the
    # decision is exposed in `hcma_skill` for transparency/audit.
    hcma_skill = None
    # EXPLICIT SIGNAL (out-of-band, deterministic): the user asks to 'use this skill' or 'create a
    # skill'. NOT guessed by keywords (Fable P0 opinion).
    if use_memory and body.get("skill"):
        import memory_context as MC
        sk_id = body["skill"]
        ex = MC.execute_skill_route(sk_id)
        if ex is not None and ex.get("ok"):
            resp = _synthetic_response(model, ex["texto"])
            resp["origen"] = "skill"
            resp["hcma_skill"] = {"id": sk_id, "nivel": "explicito", "ejecutado": True}
            resp["hcma_tier"] = ex.get("tier")
            resp["llm_llamado"] = False
            resp["procedencia"] = "skill"
            return resp
        if ex is not None and not ex.get("ok"):
            missing = [f.get("name") for f in (ex.get("falta") or [])]
            msg = "Missing input(s) for skill '%s': %s" % (
                sk_id, ", ".join(missing) if missing else (ex.get("razon") or "error"))
            resp = _synthetic_response(model, msg)
            resp["origen"] = "skill"
            resp["hcma_skill"] = {"id": sk_id, "nivel": "explicito", "ejecutado": False, "falta": missing}
            resp["llm_llamado"] = False
            resp["procedencia"] = "skill"
            return resp
        sb = MC.skill_block(sk_id, "explicito")
        if sb:
            volatile_blocks.append(sb)
            hcma_skill = {"id": sk_id, "nivel": "explicito"}
    elif use_memory and body.get("crear_skill"):
        r = _write_monitor({"tipo": "crear_skill", "contexto": q})
        if r.get("ok"):
            resp = _synthetic_response(
                model, "Skill candidate created (autor=modelo, unverified): %s (v%s). "
                       "A human must ratify it before it becomes canonical; it is not executable yet."
                       % (r.get("skill_id"), r.get("version")))
            resp["origen"] = "skill"
            resp["hcma_skill"] = {"decision": "crear", "skill_id": r.get("skill_id"),
                                  "version": r.get("version"), "autor": "modelo", "es_canonico": False}
            resp["llm_llamado"] = False
            resp["procedencia"] = "skill_creada"
            return resp
        resp = _synthetic_response(
            model, "Could not create the candidate: %s" % (r.get("detalle") or r.get("error")))
        resp["llm_llamado"] = False
        resp["procedencia"] = "skill_creada_error"
        return resp

    if use_memory:
        import memory_context as MC
        sk = MC.resolve_skill(q)
        if sk and sk[0] == "usar":
            # P0-C: if the skill is DECLARATIVE {inputs, formulas}, EXECUTE it deterministically
            # (do not delegate to the LLM). If it is not declarative, falls back to advisory with the
            # spec injected.
            ex = MC.execute_skill_route(sk[1])
            if ex is not None and ex.get("ok"):
                resp = _synthetic_response(model, ex["texto"])
                resp["origen"] = "skill"
                resp["hcma_skill"] = {"id": sk[1], "nivel": sk[2], "ejecutado": True}
                resp["hcma_tier"] = ex.get("tier")
                resp["llm_llamado"] = False
                resp["procedencia"] = "skill"
                return resp
            if ex is not None and not ex.get("ok"):
                # declarative but without inputs/error: ask for the missing input, do not invent.
                missing = [f.get("name") for f in (ex.get("falta") or [])]
                msg = "Missing input(s) for skill '%s': %s" % (
                    sk[1], ", ".join(missing) if missing else (ex.get("razon") or "error"))
                resp = _synthetic_response(model, msg)
                resp["origen"] = "skill"
                resp["hcma_skill"] = {"id": sk[1], "nivel": sk[2], "ejecutado": False, "falta": missing}
                resp["llm_llamado"] = False
                resp["procedencia"] = "skill"
                return resp
            sb = MC.skill_block(sk[1], sk[2])
            if sb:
                volatile_blocks.append(sb)
                hcma_skill = {"id": sk[1], "nivel": sk[2]}
            else:
                # The router pointed at a skill but it is NOT registered in the store (no spec).
                # It is exposed so the UI offers to create it; the LLM answers advisory meanwhile.
                hcma_skill = {"id": sk[1], "nivel": sk[2], "sin_spec": True}
        elif sk and sk[0] == "crear":
            hcma_skill = {"decision": "crear", "contexto": sk[1], "razon": sk[2]}
        elif sk and sk[0] == "sugerir":
            # Gray band: skill_sugerido. Does NOT execute (the UI shows a chip and the LLM answers).
            hcma_skill = {"decision": "sugerir", "skill_sugerido": sk[1], "nivel": sk[2]}
        elif sk and sk[0] == "abstener":
            # La creación de skill es decisión HUMANA (HITL, dictamen Fable 5.2): el router solo se
            # abstiene; el frontend ofrece el botón "crear skill". Se quitó el juez LLM automático:
            # (a) secuestraba la respuesta (el usuario no recibía su pedido), (b) generaba loop de
            # creación (la candidata no es canónica -> la misma consulta volvía a abstenerse y a
            # crear v1/v2/v3) y (c) "reuse" afirmaba falso sin validar id_reuse.
            hcma_skill = {"decision": "abstener", "razon": sk[1]}

    # Cached response (P0, Fable opinion): before re-querying the LLM, if there is a previous
    # advisory response from the SAME user for an exact equivalent query, with the SAME context
    # (ctx_fp) and model (model_fp), it is reused. It is a replay of the UNVERIFIED advisory, never a
    # verified fact nor an input to deterministic routes. Does not apply if a skill spec was injected.
    skill_inyectado = bool(hcma_skill and hcma_skill.get("id"))
    if use_memory and user and not skill_inyectado and not mcp_grounded:
        import memory_context as MC
        cached = MC.resolve_response(user, q, MC.ctx_fp(facts), MC.model_fp(provider, model))
        if cached is not None:
            resp = _synthetic_response(model, cached["value"])
            resp["origen"] = "respuesta_cacheada"
            resp["procedencia"] = "llm_unverified_cached"
            resp["llm_llamado"] = False
            resp["hcma_tier"] = tier
            resp["hcma_cache"] = {"key": cached["key"], "version": cached["version"],
                                  "modelo": cached.get("modelo"), "ts": cached.get("ts"),
                                  "reutilizada": True}
            resp["hcma_facts"] = MC.facts_payload(facts)
            if hcma_skill is not None:
                resp["hcma_skill"] = hcma_skill
            if egress_info is not None:
                resp["hcma_egress"] = egress_info
            return resp

    if not key and not local_enabled:
        raise GatewayError("LLM is not configured (API key missing from the panel)", status=400)

    body = _assemble_system(body, memory_block, volatile_blocks)
    resp, veredicto, intentos = _llm_with_verification(base, key, provider, body, model, q)

    # Agotado sin verificar: NO entregar la candidata alucinada (paper 1: el script es la autoridad).
    if veredicto == "fallo":
        resp = _synthetic_response(
            model, "I could not verify my response deterministically. Can you provide the source or the data?")
        resp["origen"] = "verificacion"
        resp["procedencia"] = "verificacion_fallo"
        resp["llm_llamado"] = True
        resp["hcma_verificacion"] = {"estado": "agotado", "intentos": intentos}
        if use_memory:
            import memory_context as MC
            resp["hcma_facts"] = MC.facts_payload(facts)
        return resp

    # Anti-degenerate-output guard: if the model does not answer directly (echo with timestamps,
    # spurious poem), the content is discarded and marked for audit (the original remains in
    # `degenerada_original`; it is not propagated to the chat nor to the cache).
    _msg = (resp.get('choices') or [{}])[0].get('message') or {}
    _content = _msg.get('content') or ''
    _degen, _reason_value = _degenerate_response(q, _content)
    if _degen:
        resp['degenerada'] = _reason_value
        resp['degenerada_original'] = _content
        _msg['content'] = (
            '[HCMA] Response discarded: the model returned degenerate output (%s). '
            'Try a different model.' % _reason_value)

    # Evasion/stalling detector: black-box for external, white-box for local. See detector_evasion.py.
    try:
        import os as _os
        import sys as _sys
        _scripts = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts")
        if _scripts not in _sys.path:
            _sys.path.insert(0, _scripts)
        import detector_evasion as _DE
        _ev = _DE.detect(q, _content, mode=("local" if local_enabled else "externo"))
        if _ev:
            resp["hcma_evasion"] = _ev
            try:
                import telemetry as _TEL
                _db = _os.environ.get("HCMA_DASH_TELEMETRY_DB",
                                      _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "telemetry.db"))
                _tel = _TEL.Telemetry(_db)
                if _ev.get("modo") == "local":
                    _label = (_ev.get("baseline_blackbox") or {}).get("label") or "local"
                else:
                    _label = _ev.get("label") or "externo"
                _u = resp.get("usage") or {}
                _tel.record_evasion(model, _label, _ev.get("modo") or "externo",
                                    int(_u.get("completion_tokens") or 0))
                # Contaminación de código/contenido: SOC estructural sobre la RESPUESTA del LLM
                # (inyección de prompt, exfiltración/ejecución, secretos, ofuscación). Se registra
                # con modelo + timestamp para el panel de evasión/contaminación.
                try:
                    import memory_soc as _SOC
                    _flags = _SOC.scan({"value": _content, "key": "", "fuente": "llm",
                                        "verified": False, "authority": False,
                                        "derived_from": {}, "meta": {}})
                    for _f in _flags:
                        _regla = _f.get("regla") or "contaminacion"
                        _tel.record_contaminacion(model, _regla)
                        # (safe-mode) además de telemetría, EMITE el incidente `vector=contaminacion`
                        # al monitor (canal watcher) para que `incident_signals` degrade a DEGRADED.
                        # Best-effort: un fallo de conexión NO interrumpe la respuesta del LLM.
                        _r = _register_soc_incident(model, _regla,
                                                      detalle=_f.get("detalle") or "")
                        if not _r.get("ok"):
                            print("[llm-gateway] AVISO: SOC no pudo registrar incidente: %s" % _r,
                                  file=sys.stderr, flush=True)
                except Exception as _e:
                    # (fix) a disabled SOC must NOT be silent: log it so a rename/typo from the
                    # migration can never leave the contamination panel empty without a trace.
                    print("[llm-gateway] AVISO: SOC de contaminación no disponible: %s" % _e,
                          file=sys.stderr, flush=True)
            except Exception:
                pass
    except Exception:
        pass

    if hcma_skill is not None:
        resp["hcma_skill"] = hcma_skill
    # Provenance set by CODE (not by the LLM): the model's advisory is general knowledge NOT
    # verified against HCMA. It remains structured for audit (hash chain / dashboard).
    if veredicto == "ok":
        resp["procedencia"] = "llm_verificado_mec"
        resp["hcma_verificado"] = True
        resp["hcma_verificacion"] = {"estado": "ok", "intentos": intentos}
    else:
        resp["procedencia"] = "llm_unverified"
    if mcp_grounded:
        # MCP grounding marker (M4): the response was grounded in governed external evidence, which
        # remains UNVERIFIED. `hcma_mcp` carries the audit summary (server/tool + counts, no values).
        resp["hcma_mcp"] = mcp_summary
        if veredicto != "ok":
            resp["procedencia"] = "llm_grounded_mcp"
    if use_memory:
        import memory_context as MC
        resp["hcma_facts"] = MC.facts_payload(facts)
        if tier is not None:
            resp["hcma_tier"] = tier
        if egress_info is not None:
            resp["hcma_egress"] = egress_info
        # P1.1: make the alias miss noisy (legacy surface without edge), for health/telemetry.
        if alias_legacy_unresolved:
            resp["hcma_alias_unresolved"] = alias_legacy_unresolved
        # Entity block resolved via alias (hop 2, fable_propiedad_llm_fable.md opinion): exposes the
        # injected evidence (entidad/complete) for transparency/audit.
        if entity_alias is not None:
            resp["hcma_alias"] = entity_alias
        # Advisory response cache (P0, Fable opinion): return the candidate so app._chat ENQUEUES it
        # (write outside the gateway, via monitor op `escribir_respuesta`).
        if user and not skill_inyectado and not mcp_grounded:
            import hcma_respcache as RC
            ok_cache, _reason = RC.eligible(body, resp, q)
            if ok_cache:
                resp["cache_candidate"] = RC.candidate(user, q, facts, provider, model, resp)
    return resp


_gt._bind_gateway(sys.modules[__name__])
_gv._bind_gateway(sys.modules[__name__])
