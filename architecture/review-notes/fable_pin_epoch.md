## BUG 1: CONFIRMADO

`hcma-setup.sh` calcula `sha256(64 chars hex ASCII)` y el runtime calcula `sha256(32 bytes binarios)`. Nunca coinciden, así que se rechaza el 100% de las firmas.

**Representación canónica:** `sha256` de los 32 bytes crudos de la pública, en hex minúscula. El pin debe comprometer la clave, no su encoding: el hash del hex depende de mayúsculas, CRLF y espacios. Además `tr -d '\n'` y `.strip()` no normalizan igual.

**Fix:** en `hcma-setup.sh`. `asymmetric_signature.py` ya hace lo correcto y no se toca.

```bash
set -euo pipefail
PUB="${SIGNER_HOME}/humano_ed25519.pub"
PIN_FILE=/etc/hcma/publica.pin

HEX="$(tr -d '[:space:]' < "$PUB")"
[[ "$HEX" =~ ^[0-9a-fA-F]{64}$ ]] || { echo "pública inválida" >&2; exit 1; }

PIN_RAW="$(python3 -c 'import sys,hashlib; print(hashlib.sha256(bytes.fromhex(sys.argv[1])).hexdigest())' "$HEX")"
PIN_LEGACY="$(tr -d '\n' < "$PUB" | sha256sum | cut -d' ' -f1)"   # formato viejo (bug)

ESCRIBIR=1
if [[ -f "$PIN_FILE" ]]; then
  ACTUAL="$(tr -d '[:space:]' < "$PIN_FILE")"
  if   [[ "$ACTUAL" == "$PIN_RAW"    ]]; then ESCRIBIR=0            # ya migrado
  elif [[ "$ACTUAL" == "$PIN_LEGACY" ]]; then echo "migrando pin legacy -> raw"
  else echo "ABORT: el pin instalado no corresponde a la pública actual" >&2; exit 1
  fi
fi
if (( ESCRIBIR )); then
  TMP="$(mktemp /etc/hcma/.publica.pin.XXXXXX)"
  printf '%s\n' "$PIN_RAW" > "$TMP"
  chown root:root "$TMP"; chmod 0644 "$TMP"
  mv -f "$TMP" "$PIN_FILE"                                          # reemplazo atómico
fi
```

Alternativa sin Python: `xxd -r -p`, pero agrega dependencia de `xxd`.

**Migración:**
- **No regenerar a ciegas.** Re-pinear desde el `.pub` que esté hoy en disco es un segundo TOFU: si alguien reemplazó la pública, la bendecís.
- **Usar el pin legacy como prueba de continuidad.** Si el pin instalado coincide con el hash legacy de la pública actual, es la misma clave pineada originalmente y se reescribe en formato canónico. Si no coincide con ninguno de los dos formatos, se aborta y se revisa a mano.
- **Es idempotente.** Re-ejecutar con el pin ya migrado no hace nada.
- **No soportar ambos formatos en runtime.** No hay compatibilidad que preservar, porque ninguna firma verificó jamás con el pin viejo. Sería un camino legacy permanente en el ancla de confianza sin beneficio.

## BUG 2: CONFIRMADO

Con `/var/lib/hcma-monitor/epoca = 0`, `epoca_vigente` es `0` (no `None`). El payload del CLI no trae `epoca`, entonces `epoca_auth is None` y cae en `continue`. Supongo que el lector de época no convierte `0` en `None` con algo tipo `or None`; verificalo.

**Fix:** sí, single source of truth. Borrar del CLI el payload, `canon_art` y `_hash_accion` locales:

```python
import gobernanza_accion as GA

def _firmar_nucleo(clave_necesidad, tool_id, artifacto, ttl_seg, nonce):
    epoca = GA.leer_epoca_vigente()   # nombre hipotético: el MISMO lector que usa el monitor
    firma, nonce, exp_absoluta = GA.firmar_accion(
        clave_necesidad, tool_id, artifacto,
        ttl_seg=ttl_seg, nonce=nonce, epoca=epoca)
    ...  # persistir exactamente lo firmado, incluida epoca
```

- **Imports del firmante:** si el CLI no puede importar `gobernanza_accion` por aislamiento, mover `_payload_accion`, `canon_accion` y `hash_accion` a un módulo puro que importen ambos.
- **`epoca` va dentro del payload firmado.** Fuera de la firma, cualquiera con escritura en el store re-etiqueta autorizaciones viejas a la época nueva y anula la revocación. Verificá que `val.get("epoca")` lea del payload ya verificado, no de un sobre sin firmar.
- **Lectura de época en el CLI:** el usuario firmante necesita permiso de lectura sobre el archivo. Si existe pero es ilegible o no parseable, abortar; nunca firmar sin época.

**Divergencias adicionales:**
1. **Flag `HASH_ARTEFACTO`:** A incluye `hash_accion` y `artifacto` solo si el flag está activo; B siempre. Si el verificador reconstruye el payload con el flag apagado, la firma de B no verifica. Aun unificando, si el flag se lee del entorno de cada proceso, firmante y monitor pueden discrepar.
2. **Canonicalización:** el `json.dumps(..., default=str)` de B no está garantizado byte-idéntico a `canon_accion` (separadores, `ensure_ascii`, normalización). Tampoco `_hash_accion` local frente a `GA.hash_accion`. Además `default=str` no es determinista para sets u objetos.
3. **Orden de claves:** A y B insertan en orden distinto. Es inocuo solo si `FA.firmar` canonicaliza con `sort_keys`; no lo puedo confirmar sin ver ese código.
4. **Nonce:** en el snippet, `firmar_accion(nonce=None)` no genera nonce. Si no está elidido, firma `nonce: null` y no hay anti-replay. Debe generar `secrets.token_hex(16)` cuando viene `None`.
5. **Fail-open de época:** si el archivo de época no existe, `epoca_vigente is None` y se salta todo el chequeo. Borrar el archivo revive autorizaciones revocadas. En producción, época ausente debe ser rechazo.

## Riesgos de un fix naif

- **Arreglar el runtime en vez de `hcma-setup.sh`** (hashear el hex): el ancla queda dependiente del encoding.
- **Pin vacío silencioso:** sin `pipefail` ni validación, si falta el `.pub` o falla la decodificación se pinea `sha256("")` = `e3b0c442…b855`. El código actual ya tiene este problema.
- **`install ... /dev/stdin` no es atómico:** un corte a mitad deja el pin vacío o truncado. Usar tmp + `mv`.
- **Hardcodear `"epoca": 0` en el CLI:** funciona hasta la primera rotación y perpetúa la doble implementación.
- **Desplegar un solo fix:** arreglar el Bug 1 solo destapa el Bug 2. Van juntos.
- **Flag de ablación en producción:** con `HASH_ARTEFACTO` apagado, la firma humana autoriza cualquier artefacto para ese `tool_id`. El monitor debe exigir `hash_accion` por política propia, sin depender del flag del firmante.
- **Falta de test end-to-end:** el pipeline nunca verificó una firma real. Agregar a CI: firmar con el CLI y que `autorizacion_vigente` acepte; subir la época y que rechace; un vector dorado del payload canónico.