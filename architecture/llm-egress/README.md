# hcma-llm-egress — egreso HTTPS gobernado del gateway LLM

El gateway del dashboard (`dashboard/llm_gateway.py`) sale a los proveedores LLM (POST
`/chat/completions`, GET `/models`) **a través de este daemon**, no con `urllib` directo.

```
dashboard (gateway) ──unix──▶ hcma-llm-egress ──TLS──▶ proveedor
   _http()  [métricas]         allowlist root-owned       (IP pública validada y pinned)
```

## Por qué un daemon aparte y no `hcma-proxy`
`hcma-proxy` es deliberadamente mínimo: solo GET/HEAD sin body, devuelve un hash y no el cuerpo.
Un chat necesita POST con prompt y recibir la respuesta. Extenderlo rompería sus invariantes, así
que acá hay **otro UID, otro socket y otra regla nft**; solo se comparte la validación de IP
pública (`hcma_proxy._validar_ip_no_bloqueada`). Dictamen: `review-notes/fable_gateway_proxy.md`.

## Qué garantiza
| | |
|---|---|
| Destinos | Allowlist **root-owned** `/etc/hcma/llm-egress.json`: host exacto, método y regex de path. Un host público que no esté listado se bloquea. |
| Headers | Los arma el daemon (lista blanca). La credencial va en header según el host (`bearer` / `x-api-key` / `x-goog-api-key`), **nunca en la URL**. |
| Red | DNS exacto, todas las IPs públicas, conexión pinned a la IP validada (anti rebinding), TLS verificado, sin redirects. |
| Límites | request 2 MiB, respuesta 16 MiB, deadline total, sin streaming (`stream:true` se rechaza), 8 conexiones simultáneas. |
| Fail-closed | Daemon caído ⇒ el chat devuelve **503 `proxy_down`**. No hay fallback automático. |
| Auditoría | `/var/lib/hcma-llm-egress/audit.jsonl`: trace_id, uid, host/path, status, tamaños, sha256 y tiempos por etapa. **Nunca body ni key.** |

## Lo que NO garantiza (honestidad)
- **No es enforcement todavía.** El dashboard corre como el usuario de escritorio; `SO_PEERCRED`
  autentica *ese usuario*, y nada le impide hacer `urllib` directo desde el mismo UID. Hoy da:
  punto único de egreso, allowlist de destinos, auditoría y métricas.
- Para convertirlo en enforcement hacen falta **ambas** cosas: (a) **custodia de la key**
  (`hcma-key-custody.sh`: el daemon usa su propia key e ignora la del cliente) con la key **borrada de
  `llm_config.json` y rotada**, y/o (b) dar al dashboard un **UID propio** con una regla
  `skuid` que le corte el egreso externo. Ninguna está activa por defecto.
- Sin streaming; el panel ya no puede cambiar el host: agregar un proveedor = editar
  `/etc/hcma/llm-egress.json` como root.

## Instalar
```sh
sudo sh architecture/llm-egress/deploy.sh      # usuario, código, allowlist, unidad, firewall, dashboard
```
Orden: **desplegar el daemon antes de reiniciar el dashboard** con este código; si no, el chat
falla cerrado (503) hasta que el daemon esté arriba (se ve en rojo en Resumen).

## Modos (`/etc/hcma/dash.env`, root; nunca desde el panel)
- `HCMA_LLM_EGRESS_MODE=proxy` (default). Cualquier valor desconocido ⇒ `proxy`.
- `HCMA_LLM_EGRESS_MODE=direct`: bypass explícito. Banner rojo en Resumen y `via=direct` en cada llamada.
- El LLM local (`http://127.0.0.1:…`) va directo siempre (`via=local`).

## Custodia de keys (opcional)
```sh
sudo sh architecture/llm-egress/hcma-key-custody.sh openrouter.ai     # lee la key por stdin
```
## Métricas
Resumen → «Egreso LLM»: GET/POST, status, p50/p95, bytes, errores por etapa
(`bloqueado|proxy_down|dns|connect|tls|timeout|http_4xx|http_5xx|…`), serie por minuto, última
llamadas con filtro por `trace_id`. Los errores también aparecen en «Errores recientes» con
`trace=<id>`; el mismo id viaja en el mensaje de error del chat (`[trace …]`) y en la auditoría
del daemon.

## Tests
`scripts/test_llm_egress.py` (daemon + cliente + métricas), `dashboard/test_gateway_egreso.py`
(gateway→daemon, fail-closed, sin fugas de credenciales). Sin red real: upstream TLS local.
