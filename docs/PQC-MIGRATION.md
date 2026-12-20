# Comunicado de migración criptográfica (post-quantum) — issue #102

**Fecha:** 2026-12-05
**Afecta a:** quienes clonaron/instalaron HCMA **antes** de la serie de commits
`5395675` → `173fe61` (abstracción de firma + deploy esquema-agnóstico, rama `main`).

## Qué pasó

La NSA publicó un advisory pidiendo migrar a criptografía post-quantum (PQC) "inmediatamente"
(https://words.filippo.io/nsa-advisory/). La lectura entre líneas es que **las curvas elípticas
de 256 bits (P-256 y Curve25519/X25519/Ed25519) están probablemente rotas o significativamente
debilitadas** por un ataque **clásico** (no cuántico) revelado por empresas de IA. El advisory
lista explícitamente **EdDSA (Ed25519)** entre lo que hay que inventariar como "no aprobado".

HCMA usaba **Ed25519** en todo su modelo de confianza: firmas de gobernanza (quórum/votos),
firmas de hechos, auth del dashboard y la política firmada del px-motor.

## Qué cambió (código)

1. **Abstracción de firma** (`architecture/scripts/signature_scheme.py`): registro de esquemas
   `ed25519` + `mldsa44`/`mldsa65`/`mldsa87` (ML-DSA, FIPS 204), con contrato uniforme
   (PEM privada, raw pública, raw firma).
2. **`asymmetric_signature.py`, `multisignatures.py` (quórum) y `hcma_monitor_daemon.py`**
   despachan ahora por `HCMA_SIGNATURE_SCHEME`. `auth.py` ya pasaba por `multisignatures`.
3. **Deploy esquema-agnóstico**: `hcma-install.sh` + `hcma-setup.sh` exponen
   `HCMA_SIGNATURE_SCHEME` (default `mldsa44`, ML-DSA / FIPS 204) y el pin (`sha256` de la pública)
   ya no hardcodea 64 hex (sirve para Ed25519 y ML-DSA).

## Afectación a instalaciones existentes

- **El default cambió a `mldsa44` (ML-DSA / FIPS 204)**: una instalación que venía de `ed25519`
  y re-deploya **sin** fijar `HCMA_SIGNATURE_SCHEME` pasa a generar claves ML-DSA, y sus
  claves/firmas Ed25519 persistidas dejan de validar. Para **quedarte en Ed25519**, fijá
  `HCMA_SIGNATURE_SCHEME=ed25519` antes del re-deploy (100 % backward-compatible).
- **Al pasar a ML-DSA**, las claves/firmas **Ed25519 persistidas dejan de validar**:
  - signer key (`/var/lib/hcma-signer/humano_ed25519.key` / `.pub`),
  - pubkeys del quórum (hechos `pubkey:<usuario>` en `memoria.db`),
  - firma del checkpoint (`checkpoint.sig`),
  - claves por usuario en el `auth.db` del dashboard.

## Cómo migrar (salir de Ed25519 → ML-DSA)

```sh
# 1) elegir esquema objetivo
export HCMA_SIGNATURE_SCHEME=mldsa44   # o mldsa65 / mldsa87

# 2) regenerar claves + pin (re-deploy)
sudo HCMA_SIGNATURE_SCHEME=mldsa44 sh architecture/hcma-install.sh

# 3) re-firmar o store fresco: las firmas Ed25519 viejas no validan;
#    re-registrá pubkeys, re-firmá el checkpoint, o arrancá con store fresco.
```

## Qué NO cambió

- **Cadena de hash (SHA-256)** y **tamper-evidence**: intactas (el advisory no toca SHA-256).
- **Lean** (`spec/lean/HCMA.lean`): formaliza el *hash*, no la firma → sin cambios.

## Referencias

- Matriz de decisión: [`docs/pqc-migration-matrix.md`](pqc-migration-matrix.md)
- Issue: [#102](https://github.com/charaasky/HMCA/issues/102)
