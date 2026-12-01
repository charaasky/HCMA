**Veredicto:** daemon separado, key custodiada por el proxy, allowlist root-owned, fail-closed. Sin mover la key o darle UID propio al dashboard, el proxy es solo auditoría cooperativa y no justifica el costo.

**Base del dictamen:** no verifiqué nada por mi cuenta; tomo tus HECHOS como dados. Asumo que:
- El dashboard es una unit de systemd de sistema (por el `User=`).
- El dashboard no necesita otro egreso a internet además del LLM.
- El dev tiene sudo.
- La amenaza es código comprometido o con bugs en la sesión de charasky, no el dev humano.

## A. Daemon separado
Un frame `llm` rompe los tres invariantes del proxy endurecido: los bytes salientes dejan de ser función del intent (body opaco), devuelve cuerpo y admite un segundo UID. Además, las llamadas LLM sin streaming duran minutos y pesan MB, contra el tope de 1 MiB.

- **Qué crear:** `hcma-llm-egress` con UID, socket y regla nft `skuid` propios, con el mismo patrón que la actual y sin `policy drop`.
- **Qué compartir:** el código de DNS designado, validación de IP pública y pinning, como librería. No compartir proceso, socket ni UID.
- **Límite a tener claro:** mientras el dashboard sea charasky, `SO_PEERCRED` autentica a todo el escritorio, no al dashboard.

## B. La key la custodia el proxy
El dashboard manda solo `provider_id`. La key vive en un archivo root-owned legible solo por el UID del proxy.

- **Se gana:** es el único enforcement real sin tocar UIDs, porque sin key un bypass directo al proveedor no autentica. Además la key queda atada al host y sale de la memoria y los archivos del UID de escritorio.
- **Se pierde:** el panel ya no puede editar keys ni `base_url`; pasa a ser un comando con sudo.
- **Condición:** solo sirve si borrás la key de `llm_config.json` y la rotás, porque ya estuvo expuesta a charasky. Si queda copia, la ganancia es cero.
- **Riesgo residual:** cualquier proceso de charasky puede usar la key vía socket (gastar cuota), pero no robarla, y queda logueado.
- **Google:** inyectar la key por header `x-goog-api-key` en vez de `?key=`, para que no caiga en logs. Verificá que tu endpoint lo acepte.

Pasar la key por request no aporta nada de seguridad y suma un lugar más donde redactarla.

## C. Hoy es solo auditoría
Con UID charasky y sin regla de kernel, un gateway comprometido hace urllib directo y listo. Además, el requerimiento 2 (métricas) no necesita proxy: se instrumenta en el gateway. El proxy vale la pena solo con B, con UID propio, o con ambos.

- **Cambio mínimo real:** correr el dashboard como `hcma-dash`, con una regla `skuid hcma-dash` que acepte loopback y dropee el resto. El unix socket no pasa por nft y el LLM local en 127.0.0.1:8080 sigue andando.
- **Interino de 2 líneas:** `IPAddressDeny=any` más `IPAddressAllow=localhost` en la unit. Frena bypass accidental, no compromiso: con el mismo UID se escapa vía el systemd de usuario, cron o `.bashrc`.

## D. Allowlist propia del proxy
Con B es obligatoria: sin ella, `provider_id` más una `base_url` arbitraria es un oráculo para exfiltrar la key.

- **Formato:** `providers.json` root-owned, con `provider_id → {host, 443, paths exactos, estilo de auth, ref a secreto}`.
- **Quién la controla:** root. El panel solo propone.
- **Reglas del proxy:** él arma los headers, no sigue redirects, exige body JSON válido con tope de tamaño y rechaza `stream:true`.
- **Filtro de IP pública y pinning:** quedan como defensa anti-SSRF y rebinding, pero no reemplazan la allowlist, porque no frenan exfiltración a un host público cualquiera.

## E. Fail-closed, sin fallback automático
Con B el fallback directo es estructuralmente imposible, porque el dashboard no tiene key. Eso es una ventaja.

- **Resiliencia:** `Restart=always`, socket activation y un error explícito en la UI ("proxy de egreso caído"). El LLM local queda como degradación.
- **Si igual querés modo directo:** `egress_mode=direct` en un archivo root-owned, nunca en el panel. Con banner rojo en Resumen, `via=direct` en cada evento y contador propio. Nunca automático.

## Plan mínimo
1. **Instrumentar el gateway ya.** Definir el esquema de evento: `trace_id`, método, `provider_id`, status, tiempos de dns/connect/tls/total, bytes de entrada y salida, `error_stage`, `via`. Con ring buffer de N y p50/p95 tenés el requerimiento 2 y una línea base.
2. **Crear `hcma-llm-egress`.** UID, socket y regla nft propios, `providers.json` y topes (por ejemplo, 2 MiB de request y 16 MiB de respuesta). Devuelve el cuerpo más los tiempos por etapa, y escribe un JSONL propio como verdad de auditoría, con sha256 y tamaños, sin bodies ni keys.
3. **Migrar las keys al proxy.** Borrarlas de `llm_config.json` y rotarlas. El gateway manda `provider_id` y queda en `egress_mode=proxy`, fail-closed.
4. **Dar UID propio al dashboard** con su regla `skuid`. Mientras tanto, el interino de `IPAddressDeny`.
5. **Pruebas negativas.** Un curl directo desde el UID del dashboard falla, un host fuera de la allowlist da `bloqueado`, y con el proxy caído aparece el error explícito. Después, la pestaña Resumen.

## Qué no haría
- Tocar el proxy endurecido.
- Un forward proxy genérico o CONNECT: no ve status ni bytes, y la key queda en el dashboard.
- MITM de TLS.
- Soportar streaming.
- Firmar intents con body opaco: no aporta nada.
- Una allowlist editable desde el panel.
- Fallback automático.
- `policy drop` en output.
- Loguear prompts o keys.