# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""HTTP endpoint action handlers mixin (`_HandlerActionsMixin`) for dashboard `Handler`."""
import hmac
import json
import os
import sys
import time
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import auth  # noqa: E402
import hcma_services  # noqa: E402
import llm_config  # noqa: E402
import llm_gateway  # noqa: E402
import observabilidad  # noqa: E402
import vm_config  # noqa: E402

_APP_MOD = None


def _bind_app(mod):
    global _APP_MOD
    _APP_MOD = mod


def _app():
    return _APP_MOD or sys.modules.get("app") or sys.modules[__name__]


class _HandlerActionsMixin:
    def _login(self):
        body = self._read_json()
        username = (body.get("username") or "").strip()
        password = body.get("password") or ""
        code = (body.get("code") or "").strip()
        ip = self.client_address[0]
        # anti-brute-force: exponential backoff per (username, IP), checked BEFORE the user
        # lookup so it is symmetric (does not reveal whether the username exists).
        if auth.is_locked(username, ip):
            wait = int(round(auth.backoff_remaining(username, ip)))
            return self._send(423, {"ok": False, "locked": True, "backoff_seconds": wait,
                                   "error": f"too many failed attempts; retry in {wait} s."})
        # (hallazgo: amplificación de CPU) tope por IP independiente del usuario, ANTES de quemar
        # PBKDF2: un atacante que rota usuarios inexistentes no activa el backoff por-usuario y
        # podía quemar ~145 ms de CPU por petición sin límite. 429 solo tras N fallos de ESA IP.
        if auth.ip_locked(ip):
            return self._send(429, {"ok": False, "rate_limited": True,
                                   "error": "too many failed attempts from this IP"})
        u = auth.user(username)
        if u is None or not u["enabled"]:
            # (anti-enumeración) un usuario inexistente quema el MISMO PBKDF2 (timing) y devuelve
            # la MISMA respuesta (401) que un usuario válido con contraseña incorrecta.
            auth._dummy_verify_password(password)
            # se registra para que también cuente en el tope por-IP y en el backoff por-usuario.
            auth.record_attempt(username, ip, success=False, event="usuario_inexistente")
            return self._send(401, {"ok": False, "error": "Invalid credentials"})
        if not auth.authenticate(username, password):
            auth.record_attempt(username, ip, success=False, event="credenciales_invalidas")
            # (H6) global cap — SIGNAL only, NOT a defense. Applied on the FAILED path so a
            # correct password is never blocked (the pre-auth gate re-introduced an account DoS).
            # It only changes 401→429 to signal a distributed brute-force; it does NOT throttle the
            # attacker (same number of attempts). The real defenses are: per-IP exponential backoff
            # (is_locked above), PBKDF2 password hash, and 2FA.
            if auth.failed_count(username) >= auth.MAX_LOGIN_ATTEMPTS * 3:
                return self._send(429, {"ok": False, "rate_limited": True,
                                       "error": "too many global attempts; retry in a few minutes"})
            return self._send(401, {"ok": False, "error": "Invalid credentials"})
        # contraseña correcta: recién acá se evalúa el IP. Solo delata la allowlist a quien ya
        # conoce la contraseña (no hay enumeración por status ni por timing).
        if not auth.check_ip(u, ip):
            return self._send(403, {"ok": False, "error": "IP address not authorized"})
        if u.get("totp_enabled"):
            # loginStep() (frontend) envía SOLO usuario+password para preguntar si falta 2FA:
            # un `code` vacío NO es un fallo de TOTP, es el pedido del código. No se cuenta como
            # intento fallido (antes se registraba 'totp_invalido:sin_match' en cada paso y se
            # inflaba el backoff/lockout, lo que parecía "desincronía").
            if not code:
                return self._send(200, {"ok": False, "need_code": True})
            # (hallazgo 18) los fallos de TOTP también cuentan para el bloqueo, y el éxito se
            # registra SOLO tras la autenticación completa (2FA incluida).
            if not auth.verify_totp_once(username, u["totp_secret"], code):
                off = auth.totp_offset(u["totp_secret"], code)
                ev = "totp_invalido" + (f":offset={off:+d}" if off is not None else ":sin_match")
                auth.record_attempt(username, ip, success=False, event=ev)
                return self._send(401, {"ok": False, "error": "Invalid 2FA code", "need_code": True})
            auth.record_attempt(username, ip, success=True, event="login")
            auth.touch_login(username)
            token = auth.create_session(username)
            return self._send(200, {"ok": True, "user": _app()._public_user(u)},
                              cookie=_app()._cookie_header(token))
        # primer login: forzar activación de 2FA
        secret = auth.ensure_totp_secret(username)
        if not code:
            return self._send(200, {"ok": False, "need_setup": True, "secret": secret,
                                    "otpauth_url": auth.totp_uri(secret, username)})
        if not auth.verify_totp_once(username, secret, code):
            off = auth.totp_offset(secret, code)
            ev = "totp_invalido" + (f":offset={off:+d}" if off is not None else ":sin_match")
            auth.record_attempt(username, ip, success=False, event=ev)
            return self._send(401, {"ok": False, "error": "Invalid 2FA code", "need_setup": True})
        auth.enable_totp(username, secret)
        auth.record_attempt(username, ip, success=True, event="login")
        auth.touch_login(username)
        token = auth.create_session(username)
        return self._send(200, {"ok": True, "user": _app()._public_user(auth.user(username))},
                          cookie=_app()._cookie_header(token))

    def _logout(self):
        tok = self._session_token()
        if tok:
            auth.destroy_session(tok)
        return self._send(200, {"ok": True}, cookie=_app()._cookie_header(None))

    def _change_own_password(self):
        """Own password change (self-service). Clears must_change_password.

        Preserva la sesión ACTUAL (except_token): rotar la contraseña expulsa las demás sesiones
        (cookie robado), pero no desloguea a quien la cambia desde el dashboard."""
        body = self._read_json()
        try:
            auth.change_own_password(self._user["username"],
                                     body.get("old_password", ""),
                                     body.get("new_password", ""),
                                     except_token=self._session_token())
        except ValueError as e:
            return self._send(400, {"ok": False, "error": str(e)})
        return self._send(200, {"ok": True})

    def _llm_config_set(self):
        """Saves the LLM config (panel). Whitelist only; the API key is never overwritten with empty nor
        with the masked placeholder. `api_key: null` DELETES the active provider's key. Admin-only (set the
        LLM connection)."""
        body = self._read_json()
        data = {}
        for k in llm_config.FIELDS:
            if k not in body:
                continue
            v = body[k]
            if k == "api_key":
                if v is None:
                    data["api_key"] = None  # explicit deletion
                elif str(v) and not str(v).startswith("••••"):
                    data["api_key"] = v  # new key
                continue
            data[k] = v
        if "model_type" in data:
            mt = data["model_type"]
            if mt in ("", None, False):
                data["model_type"] = ""
            elif mt not in ("text", "image_in", "image_out", "audio_in", "audio_out",
                            "video", "multimodal"):
                return self._send(400, {"ok": False, "error": "invalid model_type: %s" % mt})
        if "local_llm" in body:
            ll = body["local_llm"]
            if not isinstance(ll, dict):
                return self._send(400, {"ok": False, "error": "local_llm must be an object"})
            try:
                port = int(ll.get("port") or 8080)
            except (TypeError, ValueError):
                return self._send(400, {"ok": False, "error": "invalid local_llm.port"})
            data["local_llm"] = {
                "enabled": bool(ll.get("enabled")),
                "port": max(1, min(port, 65535)),
                "model": str(ll.get("model") or "local").strip() or "local",
            }
        llm_config.save(data)
        return self._send(200, {"ok": True, "config": llm_config.masked()})

    def _llm_key_delete(self):
        """Deletes ONE provider's API key (without changing the active provider). Admin-only.

        Fable (fable_llm_key_perdida): deletion must not go through `save` because `save` would also change
        the active provider."""
        body = self._read_json()
        provider = body.get("provider") or ""
        if not provider:
            return self._send(400, {"ok": False, "error": "provider is required"})
        llm_config.delete_api_key(provider)
        return self._send(200, {"ok": True, "config": llm_config.masked()})

    def _llm_test(self):
        """Tests the provider connection (lists /models). Uses the form values if they come in the body.
        The key is resolved ANTI-LEAK via conn_for: only reuses the provider's saved key if the origin of
        base_url matches the saved one (never sends the key to an arbitrary host)."""
        body = self._read_json()
        base, key, provider = llm_gateway.conn_for(
            body.get("provider"), body.get("base_url"), body.get("api_key"))
        if not key:
            return self._send(400, {"ok": False, "error": "API key is not configured"})
        n, err = llm_gateway.test_models(base, key, provider)
        if err:
            return self._send(502, {"ok": False, "error": err})
        return self._send(200, {"ok": True, "modelos": n,
                                "detalle": "connection OK (%d models)" % n})

    def _restart(self):
        """Restarts the DASHBOARD (not the governed runtime). Admin-only + audited.

        Rootless mechanism: exits with a code != 0 and systemd `Restart=on-failure` relaunches it. Only
        applies when running under hcma-dashboard.service; in dev (python3 app.py) it simply terminates the
        process."""
        import threading
        actor = self._user.get("username") if self._user else "?"
        print(f"[restart] dashboard restart requested by {actor}", flush=True)
        def _do():
            time.sleep(1.0)  # give margin for the response to reach the client
            os._exit(1)      # exit code != 0 => systemd Restart=on-failure relaunches
        threading.Thread(target=_do, daemon=True).start()
        return self._send(200, {"ok": True,
                                "detalle": "restarting dashboard (sign in again in about 5 seconds)"})

    def _service_action(self):
        """Controla el ciclo de vida de un servicio HCMA (relanzar/matar).

        Admin-only. La mutación va por un helper privilegiado con allowlist cerrado
        (sudo NOPASSWD + /usr/local/sbin/hcma-ctl); sin él, falla cerrado."""
        body = self._read_json()
        service = (body.get("service") or "").strip()
        action = (body.get("action") or "").strip()
        if not service or not action:
            return self._send(400, {"ok": False, "error": "service and action are required"})
        actor = self._user.get("username") if self._user else "?"
        print(f"[servicio] {actor} -> {action} {service}", flush=True)
        r = hcma_services.service_action(service, action)
        return self._send(200 if r.get("ok") else 502, r)

    def _vm_config_set(self):
        """Actualiza los parámetros de la VM (vcpu/mem/smt) y la relanza. Admin-only.

        La mutación va por el helper privilegiado (sudo NOPASSWD + /usr/local/sbin/hcma-ctl vm-set):
        valida, reescribe machine-config atómico, regenera el drop-in de límites y reinicia, con
        rollback si falla. Sin el helper, falla cerrado."""
        body = self._read_json()
        actor = self._user.get("username") if self._user else "?"
        print(f"[vm] {actor} -> vcpu={body.get('vcpu_count')} "
              f"mem={body.get('mem_size_mib')} smt={body.get('smt')}", flush=True)
        r = vm_config.vm_config_set(body.get("vcpu_count"),
                                    body.get("mem_size_mib"), body.get("smt"))
        return self._send(200 if r.get("ok") else 502, r)

    def _gateway_authorized(self):
        """OpenAI-compatible gateway auth: Authorization: Bearer <gateway_key>.

        The gateway key is its own (llm_config.gateway_key), distinct from the provider's API key.
        Constant-time comparison over BYTES: hmac.compare_digest rejects non-ASCII str with
        TypeError, so a non-ASCII bearer token (which can never match the ASCII key) is rejected
        as invalid instead of crashing the request."""
        auth = self.headers.get("Authorization", "")
        token = ""
        if auth[:7].lower() == "bearer ":
            token = auth[7:].strip()
        gateway = llm_config.gateway_key()
        try:
            token_b = token.encode("ascii")
        except UnicodeEncodeError:
            token_b = b""
        gateway_b = gateway.encode("ascii", "ignore")
        if not token_b or not hmac.compare_digest(token_b, gateway_b):
            self._send(401, {"error": {"message": "gateway key is invalid or missing",
                                       "type": "invalid_request_error", "code": "invalid_api_key"}})
            return False
        # (issue #31) a shared bearer key must not allow unbounded credit burn.
        if _app()._gateway_rate_limited(self.client_address[0]):
            self._send(429, {"error": {"message": "rate limit exceeded",
                                       "type": "rate_limit_error", "code": "rate_limit_exceeded"}})
            return False
        return True

    def _llm_gateway_chat(self):
        # (dictamen Fable privacidad #1) el body crudo del cliente NO puede elegir `usuario`:
        # el endpoint /v1 solo autentica la gateway key, no la sesión de un usuario.
        body = llm_gateway.no_user_gateway(self._read_json())
        try:
            resp = llm_gateway.chat_completions(body)
        except llm_gateway.GatewayError as e:
            return self._send(e.status, {"error": {"message": e.message,
                                                   "type": "api_error", "code": "gateway_error"}})
        except Exception as e:
            # (hallazgo #6) no filtrar str(e) al cliente (rutas/errores internos del proveedor):
            # se registra server-side y se devuelve un mensaje genérico.
            observabilidad.register_error("gateway", e, self.path, _app().ERROR_LEDGER)
            return self._send(500, {"error": {"message": "internal gateway error",
                                               "type": "api_error", "code": "internal"}})
        return self._send(200, resp)

    def _llm_gateway_key_regenerate(self):
        """Regenerates the gateway key and returns the NEW one in clear (shown ONCE). Admin."""
        key = llm_config.regenerate_gateway_key()
        return self._send(200, {"ok": True, "gateway_key": key})

    def _llm_models(self):
        """Lists the provider's FREE models (catalog /models, pricing=0), with their type.

        GET: uses the saved config. POST: body {provider, base_url, api_key?, type?} to use the current
        form. The key is resolved anti-leak via conn_for (only reuses the saved one if the origin of
        base_url matches the saved one)."""
        body = {}
        if getattr(self, "command", "") == "POST":
            try:
                body = self._read_json() or {}
            except Exception:
                body = {}
        qs = parse_qs(urlparse(self.path).query)
        kind = body.get("type") or qs.get("type", [""])[0] or None
        # `free_only` only makes sense on OpenRouter (the only one with pricing=0). For other
        # providers the frontend sends free_only=False and the catalog returns all.
        free_only = bool(body.get("free_only", True))
        if "free_only" in qs:
            free_only = qs.get("free_only", [""])[0].lower() not in ("0", "false", "no")
        try:
            models = llm_gateway.fetch_models(
                free_only=free_only, type=kind,
                provider=body.get("provider"), base_url=body.get("base_url"),
                api_key=body.get("api_key"))
        except llm_gateway.GatewayError as e:
            return self._send(e.status, {"ok": False, "error": e.message})
        except Exception as e:
            return self._send(500, {"ok": False, "error": str(e)})
        return self._send(200, {"ok": True, "models": models})

    def _chat_attach_pdf(self):
        """Attaches a PDF to the chat: extracts its text (pdftotext) and returns it to the frontend.

        The frontend sends {filename, data(base64)}; the backend returns {text, chars} so the text is
        injected as document context (not memory) in the chat turn."""
        body = self._read_json()
        filename = body.get("filename") or "documento.pdf"
        if not isinstance(filename, str) or not filename.strip():
            filename = "documento.pdf"
        text, err = _app()._extract_pdf_text(body.get("data") or "")
        if err:
            return self._send(400, {"ok": False, "error": err})
        return self._send(200, {"ok": True, "filename": filename,
                                "chars": len(text), "text": text})

    def _chat_ingest(self):
        """Ingests an ORIGIN (PDF, text/other document, or web link) into governed memory.

        Body: {filename?, data(base64)?, url?, texto?}. Creates root doc:<tipo>:<sha256> + facts with
        derived_from (lineage), for legal deletion by inheritance."""
        body = self._read_json()
        filename = body.get("filename") or ""
        user = (self._user or {}).get("username", "desconocido")
        scope = "publico" if body.get("publico") is True else "privado"
        r = _app()._ingest_document(filename, body.get("data") or "",
                              body.get("url") or "", body.get("texto") or "", user,
                              alcance=scope)
        return self._send(200 if r.get("ok") else 400, r)

    def _chat_ingest_pdf(self):
        """Compat: alias of unified ingestion (PDF only)."""
        return self._chat_ingest()

    def _chat_clarify(self):
        """Resuelve una clarificación del denylist: re-envía el write con `intent`
        ('supersede' = valor nuevo / 'relearn' = mismo contenido re-dicho).
        Acepta {id, intent} (clarificación pendiente del writeback) o {key, value, intent} (directa)."""
        body = self._read_json()
        intent = body.get("intent")
        if intent not in ("supersede", "relearn"):
            return self._send(400, {"ok": False, "error": "intent debe ser 'supersede' o 'relearn'"})
        user = (self._user or {}).get("username", "")
        is_admin = (self._user or {}).get("role") == "admin"
        if body.get("id"):
            import writeback_queue as WB
            r = WB.resolve_clarification(body["id"], intent, for_user=user, is_admin=is_admin)
            status = (403 if "forbidden" in str(r.get("error", ""))
                      else (200 if r.get("ok") else 400))
            return self._send(status, r)
        key = body.get("key")
        value = body.get("value")
        if not isinstance(key, str) or not key or value is None:
            return self._send(400, {"ok": False, "error": "key y value son requeridos"})
        alcance = "publico" if body.get("publico") is True else "privado"
        r = _app()._incident_op_via_monitor({"tipo": "escribir_hecho", "key": key, "value": value,
                                       "usuario": user, "alcance": alcance, "intent": intent})
        return self._send(200 if r.get("ok") else 400, r)

    def _chat_clarifications(self):
        """Lista las clarificaciones pendientes del writeback (chat asíncrono), aisladas por dueño."""
        role = (self._user or {}).get("role", "")
        if not auth.can_act(role):
            return self._send(200, {"clarifications": []})
        user = (self._user or {}).get("username", "")
        import writeback_queue as WB
        return self._send(200, {"clarifications": WB.pending_clarifications(
            for_user=user, is_admin=(role == "admin"))})

    def _chat(self):
        """Dashboard chat (authenticated session): calls the gateway with optional HCMA memory.

        If `use_memory` is active, besides INJECTING current memory, it extracts the facts declared by the
        user in the last turn and PERSISTS them via the monitor (source usuario), so they remain available
        to any other model/session."""
        body = self._read_json()
        messages = body.get("messages") or []
        if not messages:
            return self._send(400, {"ok": False, "error": "messages are required"})
        user = (self._user or {}).get("username", "")
        # La tilde (destildada=privado, default seguro) del ÚLTIMO turno del usuario rige el
        # alcance del cálculo y de la ingesta; no se deduce del LLM ni del body no autenticado.
        alcance = "privado"
        for _m in reversed(messages or []):
            if (_m or {}).get("role") == "user":
                alcance = "publico" if _m.get("publico") is True else "privado"
                break
        # La marca `publico` (tilde del chat) es metadata de HCMA: no viaja al proveedor LLM.
        msgs_llm = [{k: v for k, v in (m or {}).items() if k != "publico"} for m in messages]
        req = {
            "model": body.get("model") or llm_config.load().get("model"),
            "messages": msgs_llm,
            "hcma_memory": bool(body.get("use_memory")),
            "usuario": user,
            "alcance": alcance,
        }
        if body.get("attachments"):
            req["attachments"] = body["attachments"]
        if body.get("skill"):
            req["skill"] = body["skill"]
        if body.get("crear_skill"):
            req["crear_skill"] = True
        if body.get("reasoning") is not None:
            req["reasoning"] = body["reasoning"]
        if body.get("diseno"):
            # Tilde explícito de diseño/fabricación: no se infiere del texto.
            req["diseno"] = True
        try:
            resp = llm_gateway.chat_completions(req)
        except llm_gateway.GatewayError as e:
            return self._send(e.status, {"ok": False, "error": e.message})
        except Exception as e:
            return self._send(500, {"ok": False, "error": "chat: %s" % e})
        if req["hcma_memory"]:
            try:
                import writeback_queue as WB
                WB.enqueue(messages, user=user)
                cand = resp.get("cache_candidate")
                if cand:
                    WB.enqueue_response(cand)
            except Exception as e:
                observabilidad.register_error("dashboard", e, "writeback_queue", _app().ERROR_LEDGER)
        return self._send(200, {"ok": True, "response": resp})

    def _fabricar_domain(self):
        """Diseño/fabricación: flujo completo gobernado (candidata → gate honesto → PDF).

        El LLM redacta la candidata y la capa determinista la gradúa con honestidad: SIN una spec
        ratificada por humano (fuente ingeniero/usuario) el grado queda en
        'formula_suelta'/'derivado_bajo_supuesto', NUNCA 'fabricable'. El PDF es un entregable
        CANDIDATO (no fabricable). Devuelve la candidata, el gate y el PDF en base64.
        """
        username = (self._user or {}).get("username", "")
        if not _app()._fabricar_rate_ok(username):
            return self._send(429, {"ok": False, "rate_limited": True,
                                   "error": "demasiadas solicitudes de fabricación; reintentá en un minuto"})
        if not _app()._FABRICAR_SEM.acquire(blocking=False):
            return self._send(429, {"ok": False, "rate_limited": True,
                                   "error": "fabricación ocupada; reintentá en unos segundos"})
        try:
            body = self._read_json()
            request = body.get("request")
            if not isinstance(request, str) or not request.strip():
                return self._send(400, {"ok": False, "error": "request is required"})
            request = request.strip()
            # search_web fijado en False (revisión Fable 5.2): determinista y sin red. El cliente NO
            # controla búsqueda web (SSRF de segundo orden + exfiltración del request + costo amplificado).
            # El LLM usa prototype.call_llm (ARQ_CLAUDE), no el LLM del panel — igual que el tilde existente.
            try:
                import domainless as SD
            except Exception as e:
                return self._send(500, {"ok": False, "error": "domainless no disponible: %s" % e})
            try:
                r = SD.resolve(request, use_llm=True, search_web=False)
            except Exception as e:
                return self._send(500, {"ok": False, "error": "resolución de dominio: %s" % e})
            if not isinstance(r, dict):
                return self._send(500, {"ok": False, "error": "resolución de dominio devolvió un resultado inválido"})
            pdf_b64 = None
            pdf_name = None
            try:
                import tempfile
                name_safe = SD._sanitize_filename(str(r.get("dominio_id") or "sin_dominio"))
                # TemporaryDirectory: limpia el .tex/.pdf/.aux (no fuga de disco, revisión Fable 5.2).
                with tempfile.TemporaryDirectory(prefix="hcma_fabricar_") as out_dir:
                    out_tex = os.path.join(out_dir, f"{name_safe}.tex")
                    pdf_path = SD.generate_pdf(r, out_tex)
                    if pdf_path and os.path.exists(pdf_path):
                        import base64
                        with open(pdf_path, "rb") as fh:
                            pdf_b64 = base64.b64encode(fh.read()).decode("ascii")
                        pdf_name = os.path.basename(pdf_path)
            except Exception as e:
                observabilidad.register_error("dashboard", e, "domain_fabricar_pdf", _app().ERROR_LEDGER)
            gate = r.get("gate") or {}
            model = "desconocido"
            try:
                import llm_config as _lc
                model = os.environ.get("ARQ_CLAUDE") or _lc.load().get("model") or "default"
            except Exception:
                pass
            payload = {
                "ok": True,
                "estado": r.get("estado"),
                "dominio_id": r.get("dominio_id"),
                "candidata": r.get("candidata"),
                "gate": gate,
                "canonico": bool(gate.get("es_canonico")),
                "ratificado": False,  # este endpoint nunca ratifica: siempre entregable candidato
                "modelo": model,
                "pdf": pdf_b64,
                "pdf_nombre": pdf_name,
                "honestidad": ("entregable candidato (autor=modelo, sin ratificación humana): "
                               "no es fabricable hasta que un humano ratifique la spec y las "
                               "pruebas doradas pasen de forma determinista."),
            }
            return self._send(200, payload)
        finally:
            _app()._FABRICAR_SEM.release()

    def _users_op(self, path):
        body = self._read_json()
        try:
            if path == "/api/users":
                auth.create_user(body.get("username", ""), body.get("password", ""),
                                 body.get("role", "viewer"), body.get("allowed_ips", ""))
                return self._send(200, {"ok": True})
            if path == "/api/users/update":
                # session_ttl comes in SECONDS (0 or empty => global default)
                ttl = body.get("session_ttl")
                if ttl in ("", None):
                    ttl = None
                auth.update_user(body.get("username", ""), role=body.get("role"),
                                 enabled=body.get("enabled"),
                                 allowed_ips=body.get("allowed_ips"),
                                 session_ttl=ttl)
                return self._send(200, {"ok": True})
            if path == "/api/users/delete":
                auth.delete_user(body.get("username", ""), self._user["username"])
                return self._send(200, {"ok": True})
            if path == "/api/users/reset_password":
                auth.set_password(body.get("username", ""), body.get("password", ""))
                return self._send(200, {"ok": True})
            if path == "/api/users/reset_totp":
                username = body.get("username", "")
                secret = auth.reset_totp(username)
                return self._send(200, {"ok": True, "secret": secret,
                                        "otpauth_url": auth.totp_uri(secret, username)})
            return self._send(404, {"ok": False, "error": "Unknown user operation"})
        except ValueError as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _incident_action(self, action):
        # PRODUCTION: the mutation goes through the MONITOR (single writer), via socket. The
        # dashboard is read-only over the store; it never writes incidents directly. `accion` ∈
        # {rehabilitar (direct), parchar (remove threat and rehabilitate), eliminar (terminal)}.
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > _app().MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            iid = body.get("id")
            if not isinstance(iid, str) or not iid:
                return self._send(400, {"ok": False, "error": "id is required"})
            author = getattr(self, "_user", {}).get("username", "desconocido")
            # (issue #207) security-degrading actions (de-quarantine / delete / patch-and-remove)
            # require multi-signature quorum when there is more than one user who can act — the SAME
            # gate as /api/actions/propose. Without this a `user` could bypass the quorum by calling
            # this direct route. `quarantine` (a NEW restriction) stays direct.
            if action in ("rehabilitate", "patch", "delete") and _app()._n_users_active() > 1:
                reason = body.get("reason", "")
                if not isinstance(reason, str) or not reason.strip():
                    return self._send(400, {"ok": False, "error": "reason is required for quorum"})
                action_type = {"rehabilitate": "rehabilitate_incident",
                               "patch": "patch_rehabilitate_incident",
                               "delete": "delete_incident"}[action]
                payload = {}
                if action == "patch":
                    payload = {"mitigation": body.get("mitigation", "mitigado por humano")}
                elif action == "delete":
                    payload = {"reason": reason}
                r = _app()._propose_action_governed_via_monitor(action_type, iid, author, reason, payload)
                return self._send(200 if r.get("ok") else 400, r)
            if action == "rehabilitate":
                r = _app()._rehabilitar_directo_via_monitor(iid)
            elif action == "patch":
                r = _app()._patch_and_rehabilitate_via_monitor(iid, body.get("mitigation", "mitigado por humano"))
            elif action == "quarantine":
                r = _app()._incident_op_via_monitor({"operation_type": "quarantine_incident", "id": iid,
                                                "reason": body.get("reason", "cuarentena manual")})
            elif action == "delete":
                r = _app()._delete_via_monitor(iid, body.get("reason", "eliminado por humano"))
            else:
                return self._send(400, {"ok": False, "error": "unknown action"})
            return self._send(200 if r.get("ok") else 400, r)
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _revocaciones_visibles(self):
        """Propuestas de revocación pendientes visibles para el usuario actual (no-admin incluido).

        (dictamen Fable #12) un validador no-admin debe poder VOTAR informado: se filtran las
        propuestas propias (no se vota a uno mismo) y, para keys privadas ajenas, las que no puede
        tocar. El admin ve todo."""
        u = getattr(self, "_user", None) or {}
        username = u.get("username", "")
        pend = _app()._revocations_pending()
        if not pend.get("available"):
            return pend
        visibles = []
        for p in pend.get("pendientes", []):
            if p.get("propuesta_por") == username:
                continue
            if u.get("role") == "admin" or self._puede_tocar_key(p.get("key")):
                visibles.append(p)
        return {"available": pend.get("available"), "quorum": pend.get("quorum"),
                "pendientes": visibles}

    def _puede_tocar_key(self, key):
        """Una key privada `u:<dueño>:*` solo la toca su dueño o el admin."""
        import sqlite_memory as SM
        dueno = SM.owner_from_key(key)
        if dueno is None:
            return True
        u = getattr(self, "_user", None) or {}
        if u.get("role") == "admin":
            return True
        try:
            return SM.canonical_owner_id(u.get("username")) == dueno
        except ValueError:
            return False

    def _memory_delete(self, action):
        # HUMAN governance ACTION over MEMORY. "delete" PROPOSES the multi-signature deletion (does
        # not execute until quorum); "restore" removes the denylist. Goes over the MONITOR (single
        # writer) via socket. The author is the authenticated user; the MOTIVO is mandatory to
        # propose deletion (it remains immutable in the hash chain).
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > _app().MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            key = body.get("key")
            if not isinstance(key, str) or not key:
                return self._send(400, {"ok": False, "error": "key is required"})
            if not self._puede_tocar_key(key):
                return self._send(403, {"ok": False, "error": "access denied"})
            reason = body.get("reason", "")
            category = body.get("category", "otro")
            author = getattr(self, "_user", {}).get("username", "desconocido")
            if action == "delete":
                if not isinstance(reason, str) or not reason.strip():
                    return self._send(400, {"ok": False, "error": "reason for deletion is required"})
                import sqlite_memory as SM
                if SM.deletion_route(key, author, _app()._n_users_active()) == "direct":
                    # self-deletion del dueño (o mono-usuario sin co-validador) → sin quorum
                    r = _app()._delete_fact_via_monitor(key, author, reason, category)
                else:
                    # tercero (ofensivo / orden judicial / otro) → quorum multi-firma
                    r = _app()._propose_revocation_via_monitor(key, author, reason, category)
            else:
                r = _app()._restore_fact_via_monitor(key, author, reason)
            return self._send(200 if r.get("ok") else 400, r)
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _memory_vote(self):
        # STEP 2 of multi-signature deletion: a validator DIFFERENT from the proposer approves. Goes
        # over the MONITOR via socket. The author is the authenticated user (never self-approves).
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > _app().MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            key = body.get("key")
            if not isinstance(key, str) or not key:
                return self._send(400, {"ok": False, "error": "key is required"})
            if not self._puede_tocar_key(key):
                return self._send(403, {"ok": False, "error": "access denied"})
            author = getattr(self, "_user", {}).get("username", "desconocido")
            r = _app()._vote_revocation_via_monitor(key, author)
            return self._send(200 if r.get("ok") else 400, r)
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _memory_quorum(self):
        # ADMIN: configures how many distinct validators are required to execute a deletion. Goes
        # over the MONITOR via socket (single writer). Audited in the hash chain.
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > _app().MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            q = body.get("quorum")
            author = getattr(self, "_user", {}).get("username", "desconocido")
            r = _app()._set_quorum_revocation_via_monitor(q, author)
            return self._send(200 if r.get("ok") else 400, r)
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _memory_promote(self):
        """HUMAN (#293 / #281): promote an unverified `chat:*` claim to canonical over the Monitor
        single-writer socket. Requires 64-hex `expected_value_hash` (TOCTOU binding) and enforces
        owner isolation (`_puede_tocar_key`, I9)."""
        import re as _re
        import sqlite_memory as SM
        body = self._read_json()
        key = body.get("key")
        version = body.get("version")
        expected_hash = body.get("expected_value_hash", body.get("value_sha256"))
        evidence = body.get("evidence")
        intent = body.get("intent")
        if not isinstance(key, str) or not key.strip():
            return self._send(400, {"ok": False, "error": "key is required"})
        if not isinstance(version, int) or isinstance(version, bool) or version <= 0:
            return self._send(400, {"ok": False, "error": "positive integer version is required"})
        if not isinstance(expected_hash, str) or not _re.fullmatch(r"[0-9a-fA-F]{64}", expected_hash.strip()):
            return self._send(400, {"ok": False, "error": "expected_value_hash (64-char sha256) is required"})
        if intent is not None and intent not in ("supersede", "relearn"):
            return self._send(400, {"ok": False, "error": "intent must be 'supersede' or 'relearn'"})
        if not self._puede_tocar_key(key):
            return self._send(403, {"ok": False, "error": "access denied"})
        u = getattr(self, "_user", None) or {}
        author = u.get("username", "desconocido")
        owner = SM.owner_from_key(key)
        admin_override = False
        if owner is not None and u.get("role") == "admin":
            try:
                admin_override = SM.canonical_owner_id(author) != owner
            except ValueError:
                admin_override = True
        r = _app()._promote_claim_via_monitor(
            key, version, author, expected_hash.strip().lower(),
            evidence=evidence, intent=intent, admin_override=admin_override,
        )
        if r.get("ok"):
            with _app()._TTL_LOCK:
                _app()._TTL_CACHE.pop("memory", None)
                _app()._TTL_CACHE.pop("overview", None)
        return self._send(200 if r.get("ok") else 400, r)

    def _memory_ratify_skill(self):
        """HUMAN admin (#295 / #293): ratify an unverified `skill:<id>` candidate over the Monitor
        single-writer socket, requiring 64-hex `expected_value_hash` (TOCTOU binding)."""
        import re as _re
        body = self._read_json()
        skill_id = body.get("skill_id")
        if isinstance(skill_id, str) and skill_id.startswith("skill:"):
            skill_id = skill_id[len("skill:"):]
        version = body.get("version")
        expected_hash = body.get("expected_value_hash", body.get("value_sha256"))
        note = body.get("note", body.get("nota")) or ""
        if not isinstance(skill_id, str) or not skill_id.strip():
            return self._send(400, {"ok": False, "error": "skill_id is required"})
        if version is not None and (not isinstance(version, int) or isinstance(version, bool) or version <= 0):
            return self._send(400, {"ok": False, "error": "version must be a positive integer"})
        if not isinstance(expected_hash, str) or not _re.fullmatch(r"[0-9a-fA-F]{64}", expected_hash.strip()):
            return self._send(400, {"ok": False, "error": "expected_value_hash (64-char sha256) is required"})
        author = (getattr(self, "_user", None) or {}).get("username", "desconocido")
        r = _app()._ratify_skill_via_monitor(
            skill_id.strip(), version, author, expected_hash.strip().lower(), note=str(note),
        )
        if r.get("ok"):
            with _app()._TTL_LOCK:
                _app()._TTL_CACHE.pop("memory", None)
                _app()._TTL_CACHE.pop("overview", None)
        return self._send(200 if r.get("ok") else 400, r)

    def _tool_action(self):
        # HUMAN tool-governance ACTION (approve installation/cabling, mark installed, reject). Goes
        # over the MONITOR (single writer) via socket. The agent does not trigger it: only the human
        # operates the dashboard.
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > _app().MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            tool_id = body.get("tool_id")
            action = body.get("action")
            if not isinstance(tool_id, str) or not tool_id:
                return self._send(400, {"ok": False, "error": "tool_id requerido"})
            author = getattr(self, "_user", {}).get("username", "desconocido")
            # (issue #207) approve_installation / approve_wiring open NEW attack surface: require
            # multi-signature quorum in multi-user mode (same gate as /api/actions/propose). The
            # rest (reject/scan/mark) are not security-degrading and stay direct.
            if action in ("approve_installation", "approve_wiring") and _app()._n_users_active() > 1:
                reason = body.get("reason", "")
                if not isinstance(reason, str) or not reason.strip():
                    return self._send(400, {"ok": False, "error": "reason is required for quorum"})
                action_type = ("approve_tool_installation" if action == "approve_installation"
                               else "approve_tool_wiring")
                r = _app()._propose_action_governed_via_monitor(action_type, tool_id, author, reason, {})
                return self._send(200 if r.get("ok") else 400, r)
            mapping = {
                "approve_installation": ("approve_tool_installation", {}),
                "scan_install": ("scan_install_tool",
                                      {"path": body.get("path", ""),
                                       "origin": body.get("origin", "repo_privado")}),
                "mark_installed": ("mark_tool_installed",
                                     {"origin": body.get("origin", "repo_privado"),
                                      "hash_scan": body.get("hash_scan", "")}),
                "approve_wiring": ("approve_tool_wiring", {}),
                "reject": ("reject_tool", {"reason": body.get("reason", "")}),
            }
            if action not in mapping:
                return self._send(400, {"ok": False, "error": f"acción desconocida: {action}"})
            type_op, extra = mapping[action]
            r = _app()._tool_action_via_monitor(tool_id, type_op, extra)
            return self._send(200 if r.get("ok") else 400, r)
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _mcp_action(self):
        # HUMAN MCP-catalog governance ACTION (discover/register/revoke/mark_drift directos; pin con
        # quórum si hay >1 validador). Va por el MONITOR (single writer). `ingest_mcp` NO va por acá:
        # exige una autorización humana firmada fuera del dashboard (frontera UID hcma-signer).
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > _app().MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            action = body.get("action")
            server_id = body.get("server_id")
            if not isinstance(action, str) or not isinstance(server_id, str) or not server_id:
                return self._send(400, {"ok": False, "error": "action y server_id requeridos"})
            author = getattr(self, "_user", {}).get("username", "desconocido")
            # acciones directas (sin quórum): descubrir/registrar/revocar/marcar deriva
            direct = {
                "discover_server": {"operation_type": "discover_mcp_server",
                                     "descripcion": body.get("descripcion", "")},
                "register_tool": {"operation_type": "register_mcp_tool",
                                  "tool": body.get("tool"),
                                  "input_schema": body.get("input_schema"),
                                  "descripcion": body.get("descripcion", ""),
                                  "riesgo": body.get("riesgo", 1)},
                "revoke_server": {"operation_type": "revoke_mcp_server",
                                  "reason": body.get("reason", "")},
                "revoke_tool": {"operation_type": "revoke_mcp_tool",
                                "tool": body.get("tool"),
                                "reason": body.get("reason", "")},
                "mark_drift": {"operation_type": "mark_mcp_tool_drift",
                               "tool": body.get("tool"),
                               "reason": body.get("reason", "")},
            }
            if action in direct:
                op = {"server_id": server_id}
                op.update(direct[action])
                r = _app()._incident_op_via_monitor(op)
                return self._send(200 if r.get("ok") else 400, r)
            # pin: abre superficie nueva => quórum multi-firma si hay co-validador, directo si no.
            if action in ("pin_server", "pin_tool"):
                action_type = "pin_mcp_server" if action == "pin_server" else "pin_mcp_tool"
                payload = {}
                if action == "pin_tool":
                    tool = body.get("tool")
                    input_schema = body.get("input_schema")
                    # Validación ANTES de proponer: no crear una propuesta de quórum con un contrato
                    # vacío/malformado (el hash_schema ataría un contrato degenerado).
                    if not isinstance(tool, str) or not tool:
                        return self._send(400, {"ok": False, "error": "tool requerido (pin_tool)"})
                    if not isinstance(input_schema, dict):
                        return self._send(400, {"ok": False, "error": "input_schema requerido (dict)"})
                    payload = {"tool": tool, "input_schema": input_schema,
                               "descripcion": body.get("descripcion", ""),
                               "riesgo": body.get("riesgo", 1)}
                if _app()._n_users_active() <= 1:
                    r = _app()._action_directa_via_monitor(action_type, server_id, author, payload)
                    r["direct"] = True
                    return self._send(200 if r.get("ok") else 400, r)
                reason = body.get("reason", "")
                if not isinstance(reason, str) or not reason.strip():
                    return self._send(400, {"ok": False, "error": "reason requerido para quórum"})
                r = _app()._propose_action_governed_via_monitor(action_type, server_id, author, reason, payload)
                return self._send(200 if r.get("ok") else 400, r)
            return self._send(400, {"ok": False, "error": f"acción MCP desconocida: {action}"})
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _action_propose(self):
        # SECURITY ACTION with quorum (de-quarantine/delete/patch incident, approve tool
        # installation/cabling). If there is ONE single user who can act, it executes DIRECTLY
        # (audited) because there is no co-validator; otherwise it PROPOSES and waits for N distinct
        # validators (active-scheme multi-signature). The dashboard never executes: it goes to the MONITOR.
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > _app().MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            type_action = body.get("action_type")
            objective = body.get("target")
            reason = body.get("reason", "")
            payload = body.get("payload") or {}
            if not isinstance(type_action, str) or not type_action:
                return self._send(400, {"ok": False, "error": "action_type required"})
            if not isinstance(objective, str) or not objective:
                return self._send(400, {"ok": False, "error": "target required"})
            author = getattr(self, "_user", {}).get("username", "desconocido")
            if _app()._n_users_active() <= 1:
                r = _app()._action_directa_via_monitor(type_action, objective, author, payload)
                r["direct"] = True
                return self._send(200 if r.get("ok") else 400, _app()._rename_api_fields(r, {"directa": "direct", "ejecutada": "executed", "ejecutable": "executable", "tipo_accion": "action_type", "objetivo": "target", "n_votos": "vote_count", "hash_propuesta": "proposal_hash", "estado": "status", "detalle": "detail", "resultado": "result"}))
            if not isinstance(reason, str) or not reason.strip():
                return self._send(400, {"ok": False, "error": "reason for execution is required"})
            r = _app()._propose_action_governed_via_monitor(type_action, objective, author, reason, payload)
            return self._send(200 if r.get("ok") else 400, _app()._rename_api_fields(r, {"directa": "direct", "ejecutada": "executed", "ejecutable": "executable", "tipo_accion": "action_type", "objetivo": "target", "n_votos": "vote_count", "hash_propuesta": "proposal_hash", "estado": "status", "detalle": "detail", "resultado": "result"}))
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _action_vote(self):
        # STEP 2: SIGNED vote from a validator DIFFERENT from the proposer. At quorum, the MONITOR
        # executes the domain (rehabilitate/delete/cable...) and marks it executed.
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > _app().MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            hash_proposal = body.get("proposal_hash")
            if not isinstance(hash_proposal, str) or not hash_proposal:
                return self._send(400, {"ok": False, "error": "proposal_hash required"})
            author = getattr(self, "_user", {}).get("username", "desconocido")
            r = _app()._vote_action_governed_via_monitor(hash_proposal, author)
            return self._send(200 if r.get("ok") else 400, _app()._rename_api_fields(r, {"directa": "direct", "ejecutada": "executed", "ejecutable": "executable", "tipo_accion": "action_type", "objetivo": "target", "n_votos": "vote_count", "hash_propuesta": "proposal_hash", "estado": "status", "detalle": "detail", "resultado": "result"}))
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})
