## BUG 1: CONFIRMED

`hcma-setup.sh` computes `sha256(64 chars hex ASCII)` while the runtime computes `sha256(32 binary bytes)`. They never match, so 100% of signatures are rejected.

**Canonical representation:** lowercase hex `sha256` of the 32 raw public-key bytes. The pin must bind the key, not its encoding: a hash of the hex depends on letter case, CRLF, and spaces. Also, `tr -d '\n'` and `.strip()` do not normalize identically.

**Fix:** update `hcma-setup.sh`. `asymmetric_signature.py` is already correct and does not need changes.

```bash
set -euo pipefail
PUB="${SIGNER_HOME}/humano_ed25519.pub"
PIN_FILE=/etc/hcma/publica.pin

HEX="$(tr -d '[:space:]' < "$PUB")"
[[ "$HEX" =~ ^[0-9a-fA-F]{64}$ ]] || { echo "invalid public key" >&2; exit 1; }

PIN_RAW="$(python3 -c 'import sys,hashlib; print(hashlib.sha256(bytes.fromhex(sys.argv[1])).hexdigest())' "$HEX")"
PIN_LEGACY="$(tr -d '\n' < "$PUB" | sha256sum | cut -d' ' -f1)"   # old format (bug)

ESCRIBIR=1
if [[ -f "$PIN_FILE" ]]; then
  ACTUAL="$(tr -d '[:space:]' < "$PIN_FILE")"
  if   [[ "$ACTUAL" == "$PIN_RAW"    ]]; then ESCRIBIR=0            # already migrated
  elif [[ "$ACTUAL" == "$PIN_LEGACY" ]]; then echo "migrating legacy pin -> raw"
  else echo "ABORT: installed pin does not match the current public key" >&2; exit 1
  fi
fi
if (( ESCRIBIR )); then
  TMP="$(mktemp /etc/hcma/.publica.pin.XXXXXX)"
  printf '%s\n' "$PIN_RAW" > "$TMP"
  chown root:root "$TMP"; chmod 0644 "$TMP"
  mv -f "$TMP" "$PIN_FILE"                                          # atomic replacement
fi
```

An alternative without Python is `xxd -r -p`, but it adds an `xxd` dependency.

**Migration:**
- **Do not regenerate blindly.** Pinning again from the `.pub` currently on disk is a second TOFU: a replaced public key would be accepted.
- **Use the legacy pin as evidence of continuity.** If the installed pin matches the current public key's legacy hash, it is the originally pinned key and can be rewritten in canonical format. If it matches neither format, abort and review manually.
- **Idempotent:** rerunning after migration does nothing.
- **Do not support both runtime formats.** There is no compatibility to preserve because no signature ever verified with the old pin. A permanent legacy trust-anchor path would add no benefit.

## BUG 2: CONFIRMED

With `/var/lib/hcma-monitor/epoca = 0`, `epoca_vigente` is `0` (not `None`). The CLI payload omits `epoca`, so `epoca_auth is None` and execution reaches `continue`. I assume the epoch reader does not turn `0` into `None` using something like `or None`; verify that assumption.

**Fix:** use a single source of truth. Remove the CLI's local payload, `canon_art`, and `_hash_accion` implementations:

```python
import action_governance as GA
import epoch as EP

def _sign_core(clave_necesidad, tool_id, artifacto, ttl_seg, nonce):
    epoca = EP.current_epoch()   # the same epoch reader used by the monitor
    firma, nonce, exp_absoluta = GA.sign_action(
        clave_necesidad, tool_id, artifacto,
        ttl_seg=ttl_seg, nonce=nonce, epoca=epoca)
    ...  # persist exactly what was signed, including epoca
```

- **Signer imports:** if isolation prevents the CLI from importing `action_governance`, move `_payload_accion`, `canon_accion`, and `compute_action_hash` to a pure module shared by both.
- **`epoca` belongs inside the signed payload.** Outside the signature, anyone with store write access can relabel old authorizations with a new epoch and defeat revocation. Verify that `val.get("epoca")` reads the verified payload, not an unsigned envelope.
- **CLI epoch reading:** the signer must be able to read the file. If it exists but is unreadable or unparseable, abort; never sign without an epoch.

**Additional discrepancies:**
1. **`ARTIFACT_HASH` flag:** A includes `hash_accion` and `artifacto` only when the flag is active; B always includes them. If the verifier rebuilds the payload with the flag disabled, B's signature does not verify. Even with unified code, per-process environment flags can make signer and monitor disagree.
2. **Canonicalization:** B's `json.dumps(..., default=str)` is not guaranteed to match `canon_accion` byte for byte (separators, `ensure_ascii`, normalization). The local `_hash_accion` also differs from `GA.compute_action_hash`; `default=str` is not deterministic for sets or objects.
3. **Key order:** A and B insert keys in different orders. This is harmless only if `FA.sign` canonicalizes using `sort_keys`; that cannot be confirmed without inspecting that code.
4. **Nonce:** in the snippet, `sign_action(nonce=None)` does not generate a nonce. If not omitted from the example, it signs `nonce: null` without replay protection. Generate `secrets.token_hex(16)` when it is `None`.
5. **Fail-open epoch:** if the epoch file is absent, `epoca_vigente is None` skips the entire check. Deleting the file revives revoked authorizations. Production must reject an absent epoch.

## Risks of a naive fix

- **Fixing the runtime instead of `hcma-setup.sh`** (hashing hex): the trust anchor becomes encoding-dependent.
- **Silent empty pin:** without `pipefail` or validation, a missing `.pub` or decoding failure pins `sha256("")` = `e3b0c442…b855`. The current code already has this issue.
- **`install ... /dev/stdin` is not atomic:** an interruption can leave an empty or truncated pin. Use a temporary file and `mv`.
- **Hardcoding `"epoca": 0` in the CLI:** it works only until the first rotation and perpetuates duplicate implementations.
- **Deploying just one fix:** fixing Bug 1 alone only exposes Bug 2. They must be addressed together.
- **Production ablation flag:** with `ARTIFACT_HASH` disabled, a human signature authorizes any artifact for that `tool_id`. The monitor must require `hash_accion` by its own policy, independently of the signer's flag.
- **Missing end-to-end test:** the pipeline has never verified a real signature. Add CI coverage: sign with the CLI and verify that `current_authorization` accepts it; increase the epoch and verify rejection; include a golden vector for the canonical payload.
