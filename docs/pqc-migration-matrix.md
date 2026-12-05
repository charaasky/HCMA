# Matriz de migración criptográfica (post-quantum / advisory NSA)

Ref: issue **#102** — la capa de firma de HCMA (Ed25519) está implicada por el advisory de la NSA
(https://words.filippo.io/nsa-advisory/). Este documento compara las alternativas para reemplazar
Ed25519 y decide el camino.

## Datos verificados en este entorno (no de memoria)

- **Python `cryptography` 51.0.1**: `backend.mldsa_supported()` = `True`, `backend.mlkem_supported()` = `True`.
  - ML-DSA disponible como `MLDSA44/65/87PublicKey` + `...PrivateKey` (`mldsa` module).
  - ML-KEM disponible como `MLKEM768/1024PublicKey` + `...PrivateKey` (`mlkem` module).
  - También ECDSA P-384, RSA y Ed25519 (lo que ya se usa).
- **Go 1.27.4** (para `motor-go`): `crypto/mlkem` (ML-KEM) **sí**; `crypto/mldsa`/`crypto/dilithium` (ML-DSA) **no** está en stdlib.
  - ECDSA P-384 y RSA-3072 **sí** están en stdlib (`crypto/ecdsa`, `crypto/rsa`).

## Matriz comparativa

Tamaños: pk = clave pública, sig = firma, ct = ciphertext (KEM). "Seguridad" = nivel NIST / bits equivalentes.

| Algoritmo | Tipo | pk | sig/ct | Seguridad | Post-quantum | Python `cryptography` 51 | Go 1.27 stdlib |
|---|---|---|---|---|---|---|---|
| **Ed25519** (actual) | firma | 32 B | 64 B | ~128-bit | ❌ | ✅ | ✅ |
| **ECDSA P-384** | firma | ~49/97 B | ~96–104 B | ~192-bit | ❌ | ✅ | ✅ |
| **RSA-3072** | firma | 384 B | 384 B | ~128-bit | ❌ | ✅ | ✅ |
| **ML-DSA-44** | firma | 1,312 B | 2,420 B | L2 (~128-bit) | ✅ | ✅ | ❌ |
| **ML-DSA-65** | firma | 1,952 B | 3,309 B | L3 (~192-bit) | ✅ | ✅ | ❌ |
| **ML-DSA-87** | firma | 2,592 B | 4,627 B | L5 (~256-bit) | ✅ | ✅ | ❌ |
| **ML-KEM-768** | KEM | 1,184 B | 1,088 B | L3 (~192-bit) | ✅ | ✅ | ✅ |

## Impacto del cambio de tamaño en HCMA

- Ed25519: firma 64 B = **128 chars hex**. Hoy `verify()` tiene hardcodeado `len(signature_hex) == 128`.
- ML-DSA-44: firma 2,420 B = **4,840 chars** (×38). ML-DSA-87: 4,627 B = **9,254 chars** (×72).
- Afecta:
  1. **Esquema DB** — columnas de firma en hex (`firma`, votos, pubkeys).
  2. **Cadena canónica** — la firma entra en el JSON del eslabón (la cadena crece proporcionalmente).
  3. **`verify()` / `sign()`** — el chequeo de longitud fija y el parseo hex.
  4. **Pin de confianza** — `sha256(pub)` de 64 chars **no cambia**: solo hashea una clave más grande.

## Qué NO cambia

- **Cadena de hash (I3/I4)**: SHA-256 (`hashFn` en `spec/lean/HCMA.lean`). No es una curva, el advisory no la toca. La **tamper-evidence** sigue firme.
- **Lean**: formaliza el hash, no la firma. Sin cambios.

## Recomendación por capa

### 1. Firma en Python (gobernanza: quórum, votos, hechos, auth)

**Migrar directo a ML-DSA** (ya está en `cryptography` 51; no hace falta stopgap).

- Elegir **ML-DSA-44** si se busca el reemplazo más chico con ~128-bit (equivalente a Ed25519, firma ×38).
- Elegir **ML-DSA-87** si se quiere el nivel CNSA 2.0 (256-bit), aceptando firma ×72.
- **Precondición obligatoria**: abstraer la capa de firma (hoy `ed25519` hardcodeado en `asymmetric_signature.py`) para poder swap de algoritmo sin tocar callers.

### 2. Firma en Go (`motor-go`, política firmada del px-motor)

**Revisado (2026-12-05):** motor-go usa **Ed25519 de Go stdlib** en 6 archivos y **cero** dependencias
cripto de terceros (`go.mod` solo `cilium/ebpf` + `golang.org/x/sys`):
- **Política firmada** (`policy.go`, `policy/policy.go`, `policygen/main.go`) — la firma del runtime policy.
- **Licencia** (`license.go`, `licgen/main.go`, `licserver/main.go`) — firma de licencias (`vendor.key`).
- `netsig.go` usa AES-GCM + HMAC-SHA256 (simétrico, NO implicado).

Go 1.27 **no** trae ML-DSA en stdlib. Dos caminos:
- **(a) Stopgap pragmático**: **ECDSA P-384** o **RSA-3072** (stdlib, sin dependencias nuevas) — saca del 256-bit ECC ya, pero no es post-quantum.
- **(b) ML-DSA en Go**: dependencia de terceros (p. ej. implementación auditada de Dilithium). Más trabajo de verificación de supply-chain.

### 3. Key exchange (si HCMA usa X25519)

Reemplazar por **ML-KEM** (disponible en Python `cryptography` **y** en Go `crypto/mlkem`). Sin fricción de biblioteca.

## Decisión pendiente (política)

1. **Nivel**: ML-DSA-44 (128-bit, ×38) vs ML-DSA-65 (192-bit) vs ML-DSA-87 (256-bit, CNSA, ×72). Depende de si HCMA se posiciona como "research/prototype" o como "high-assurance".
2. **motor-go**: ¿stopgap ECDSA P-384/RSA-3072 ahora, o ML-DSA vía dependencia Go ya?
3. **Alcance**: ¿aplica el advisory (NSS) a HCMA? Impacta la urgencia, no la dirección (salir del 256-bit ECC es correcto igual).

## Estado de implementación

- ✅ **Paso 1 (abstraer la capa de firma)** — DONE. `signature_scheme.py` (registro de esquemas: ed25519 + ML-DSA 44/65/87) + `asymmetric_signature.py` refactorizado para despachar por `HCMA_SIGNATURE_SCHEME` (default `ed25519`), con el chequeo de longitud de firma ahora dependiente del esquema (ya no `len==128` hardcodeado). Test: `test_signature_scheme.py` (round-trip de los 4 esquemas + swap + rechazo de longitud errónea). Backward-compatible (alias `_load_ed25519_private`).
- ⏳ **Paso 2 (refactorizar callers restantes)** — DONE. `multisignatures.py` (quórum) y `hcma_monitor_daemon.py` (verificación del checkpoint) ahora despachan por `signature_scheme`; `auth.py` ya pasaba por `multisignatures.FM`, así que quedó abstraído indirectamente. Ya no queda ningún `ed25519` importado directo en producción (solo la implementación del esquema en `signature_scheme.py` y el alias backward-compat en `asymmetric_signature.py`).
- ⏳ **Paso 3 (migración real + tamaños)** — CODE DONE: el deploy es esquema-agnóstico. `hcma-install.sh` + `hcma-setup.sh` exponen `HCMA_SIGNATURE_SCHEME` (default `ed25519`) y el pin (`sha256` de la pública) ya no hardcodea 64 hex (sirve para Ed25519 y ML-DSA). No queda ningún chequeo de tamaño Ed25519 en producción (los `len==64` que quedan son HMAC-SHA256, no implicados).
  - **Migración operativa (pendiente, a decidir)**: elegir esquema → regenerar claves/pin + re-firmar (o store fresco). Cambiar `HCMA_SIGNATURE_SCHEME` invalida las claves/firmas Ed25519 persistidas.
