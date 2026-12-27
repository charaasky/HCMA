#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""lean_verifier.py — FORMAL verification of theorems (epistemic authority).

Fable 5.2 ruling (`review-notes/fable_lean_fable.md`): Lean is NOT "just another tool"; it produces
justifications for the TMS. The security boundary is NOT a text filter: it is

  1. REAL SANDBOX (bwrap): no network, read-only rootfs except the run dir, one dir per run.
  2. STATEMENT binding: the statement comes from a TRUSTED source; the LLM only contributes the
     PROOF. The harness writes `theorem {nombre} : {enunciado} := {prueba}`, so the LLM
     cannot weaken the statement (Fable P0-1).
  3. AXIOM AUDIT: the used axioms must be ⊆ {propext, Classical.choice, Quot.sound}.
     `sorry` appears as `sorryAx`, `native_decide` as `Lean.ofReduceBool`: both are rejected.
  4. EXPLICIT states (only DEMOSTRADO enters the TMS as proof).

The `lean_lint_rapido()` substring is ONLY UX (friendly early rejection), NOT the security
boundary. The real security is sandbox + binding + axiom audit.
"""
import hashlib
import itertools
import os
import re
import shutil
import subprocess
import tempfile
import threading

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in __import__("sys").path and os.path.isdir(DEP):
    __import__("sys").path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in __import__("sys").path:
    __import__("sys").path.insert(0, SCRIPTS)

from sandbox import run_sandboxed, check_version  # noqa: E402
import vcs  # noqa: E402


# ── states (Fable 5.2 ruling) ─────────────────────────────────────────────────
DEMOSTRADO = "DEMOSTRADO"
STATEMENT_MISMATCH = "ENUNCIADO_NO_COINCIDE"
AXIOMAS_NO_PERMITIDOS = "AXIOMAS_NO_PERMITIDOS"
KERNEL_REJECTED = "RECHAZADO_KERNEL"
TIMEOUT = "TIMEOUT"
TOOL_MISSING = "FALTA_HERRAMIENTA"
SANDBOX_UNAVAILABLE = "SANDBOX_NO_DISPONIBLE"
AUDIT_FAILED = "AUDITORIA_FALLO"
RECHECK_FAILED = "RECHECK_FALLO"

# The 3 core Lean 4 axioms (sound). Any other (sorryAx, Lean.ofReduceBool,
# an `axiom` declared by the LLM, ...) is default-deny.
AXIOMAS_PERMITIDOS = {"propext", "Classical.choice", "Quot.sound"}

# PIN de la versión de Lean para el camino host (bwrap/runsc): debe coincidir con el toolchain
# pineado (`build_rootfs_lean.sh` default v4.36.0) y con capabilities.TOOLS["lean"]["version"].
LEAN_VERSION = "4.36.0"

# PIN de la imagen de la microVM Lean: sha256 de architecture/firecracker/rootfs-lean.ext4
# (build_rootfs_lean.sh, Lean v4.36.0). El supervisor (tool_supervisor.py) verifica fail-closed que
# el .ext4 físico coincide con este hash ANTES de arrancar la VM. Como este archivo está en el
# manifest firmado, editar el hash aquí se detecta en atestación.
LEAN_IMAGE_SHA256 = "sha256:dfaa98767b47e177054fbf830d534c39689c4d830f7a1074a8b961ac8db75fcf"

# Top-level declaration/command keywords that the PROOF cannot inject (defense in
# depth). The confirmed vector (adversarial suite) is `#print`/`#exit`/`#eval`, which
# start with `#`; this also blocks loose declarations (`axiom`, `def`, `set_option`, ...).
DECLARACIONES_TOP_LEVEL = frozenset({
    "theorem", "axiom", "constant", "def", "example", "opaque", "abbrev",
    "inductive", "structure", "class", "instance", "set_option", "namespace",
    "section", "end", "macro", "elab", "notation", "syntax", "declare_syntax_cat",
})

# FAST LINT (UX, not security): friendly early rejection of the obvious.
TOKENS_LINT = ("#eval", "#reduce", "#print", "unsafe", "sorry", "admit", "axiom ")

# Metaprogramming/unsafe in the PROOF (Fable ruling: 'import Proof' runs the LLM's code).
# `macro`/`elab`/`notation`/`syntax` are already rejected as top-level declarations; these tokens
# run metaprogramming WITHOUT declaring top-level (run_tac, unsafeCast, elaborators). Rejecting
# them closes the vector of redefining syntax/environment during the axiom audit.
TOKENS_METAPROGRAMACION = ("run_tac", "unsafe", "elabTerm", "TermElabM", "CommandElabM",
                           "Lean.Elab", "Lean.Meta", "ofReduceBool", "native_decide",
                           "unsafeCast")


def lean_lint_rapido(code):
    """FAST UX LINT (early rejection), NOT the security boundary.

    Returns (pasa, motivo). The real security is sandbox + binding + axiom audit."""
    if not isinstance(code, str) or not code.strip():
        return True, ""
    low = code.lower()
    for tok in TOKENS_LINT:
        if tok in low:
            return False, f"lint: {tok.strip()}"
    return True, ""


def _hash(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _lean_bin_real():
    """Resolves the REAL toolchain binary (not the elan proxy), via `elan which lean`.

    Fable: `~/.elan/bin/lean` is a proxy; with isolated HOME it does not find the toolchain. The fix is
    to resolve the real binary and pin it. Returns absolute path or None."""
    return _tool_bin_real("lean")


def _tool_bin_real(name):
    """Resolves the REAL toolchain binary for `nombre` (lean, leanchecker, ...) via elan."""
    elan = shutil.which("elan") or os.path.expanduser("~/.elan/bin/elan")
    if not elan or not os.path.exists(elan):
        return None
    try:
        r = subprocess.run([elan, "which", name], capture_output=True, text=True, timeout=30)
        if r.returncode == 0 and r.stdout.strip():
            p = r.stdout.strip().splitlines()[0].strip()
            if os.path.exists(p):
                return p
    except Exception:
        pass
    return None


def _leanchecker_bin_real():
    """Real binary of `leanchecker` (independent olean re-check, Fable ruling)."""
    return _tool_bin_real("leanchecker")


def lean_sandbox_available():
    """Is there a real sandbox (bwrap) to run Lean? Without it, the connector is fail-closed."""
    return shutil.which("bwrap") is not None


def _toolchain_root(binary):
    # binario = .../toolchains/leanprover--lean4---v4.36.0/bin/lean
    return os.path.dirname(os.path.dirname(binary))


# ── Mathlib (ro-bind + frozen LEAN_PATH, Fable ruling: option a) ──────────
# The LEAN_PATH is computed ONCE outside (`lake env printenv LEAN_PATH`) and frozen; `lake` is NOT
# run inside (it wants to write .lake and can use git/network). Here it is reconstructed from the
# `.lake` tree (main build + packages).
MATHLIB_LAKE = os.path.join(DEP, "mathlib4", ".lake")


def _mathlib_lean_paths():
    """`lib/lean` dirs of the Mathlib build (frozen per run)."""
    paths = []
    main = os.path.join(MATHLIB_LAKE, "build", "lib", "lean")
    if os.path.isdir(main):
        paths.append(main)
    pkgs = os.path.join(MATHLIB_LAKE, "packages")
    if os.path.isdir(pkgs):
        for p in sorted(os.listdir(pkgs)):
            pp = os.path.join(pkgs, p, ".lake", "build", "lib", "lean")
            if os.path.isdir(pp):
                paths.append(pp)
    return paths


def _mathlib_available():
    return bool(_mathlib_lean_paths())


def _mathlib_path_str():
    return ":".join(_mathlib_lean_paths())


# (issue #38) memory backstop. RLIMIT_AS is a VA reservation cap: without it a hostile .lean can
# reserve tens of GB and OOM the host (monitor included). Lean reserves a lot of VA under
# user-ns, so the limit is HIGH and configurable; the REAL RSS limit is the cgroup MemoryMax in
# the gVisor production path (hcma-lean-sandbox.service), not rlimit.
# NOTE: we do NOT set RLIMIT_NPROC here: it is per-UID (not per-sandbox), so on a busy desktop
# (the human user already has many processes) it makes bwrap fail with EAGAIN. The process limit
# is the cgroup TasksMax in the gVisor path; bwrap relies on --unshare-pid + --die-with-parent.
_RLIMIT_AS_GB = int(os.environ.get("HCMA_LEAN_RLIMIT_AS_GB", "12"))


def _resource_limits():
    """Resource backstop (defense in depth). NOT the main boundary (the boundary is the bwrap
    sandbox). Caps CPU, file size and VA reservation. The correct MEMORY (RSS) and PROCESS
    limits are cgroup (MemoryMax/TasksMax in the gVisor unit); RLIMIT_AS here only prevents
    catastrophic VA reservation."""
    def _apply():
        try:
            import resource as _r
            _r.setrlimit(_r.RLIMIT_CPU, (60, 60))
            _r.setrlimit(_r.RLIMIT_FSIZE, (256 << 20, 256 << 20))
            _r.setrlimit(_r.RLIMIT_AS, (_RLIMIT_AS_GB << 30, _RLIMIT_AS_GB << 30))
        except Exception:
            pass
    return _apply


def _bwrap(run_dir, troot, cmd_args, env_extra=None, timeout=60, mathlib=False):
    """Runs `cmd_args` in bwrap (delegates to `sandbox.run_sandboxed`).

    Returns the CompletedProcess. The subprocess exit code is that of the internal command (bwrap
    propagates it); a code != 0 is fail-closed for the caller. `troot` is the toolchain root
    (ro-bound at its original path) and `env_extra` are extra variables for the internal process.
    `mathlib=True` ro-binds the Mathlib build (frozen LEAN_PATH, Fable ruling)."""
    ro_bind = [(troot, troot)]
    if mathlib and os.path.isdir(MATHLIB_LAKE):
        ro_bind.append((MATHLIB_LAKE, MATHLIB_LAKE))
    env = {"LEAN_NUM_THREADS": "1", "LEAN_SRC_PATH": ""}
    env.update(env_extra or {})
    return run_sandboxed(run_dir, cmd_args, ro_bind=ro_bind, env=env,
                         timeout=timeout, preexec_fn=_resource_limits())


def _execute_sandbox(binary, run_dir, file_path="Proof.lean", output="Proof.olean", timeout=60,
                     mathlib=False):
    """Phase 1: compiles `{archivo}` → `{salida}` in bwrap. WITHOUT inline audit: the audit
    runs in a SEPARATE file/process (Phase 2) without the LLM's code (Fable ruling)."""
    troot = _toolchain_root(binary)
    lean_path = _mathlib_path_str() if mathlib else ""
    return _bwrap(run_dir, troot,
                  [binary, "-o", output, file_path],
                  {"LEAN_PATH": lean_path}, timeout, mathlib=mathlib)


def _execute_audit(binary, run_dir, toolchain_root, timeout=60, mathlib=False):
    """Phase 2: audits `Proof.olean` with a SEPARATE file (`Audit.lean` = `import Proof` +
    `#print axioms {nombre}`), 100% written by HCMA, WITHOUT the LLM's code. The LLM's proof
    lives in `Proof.lean` (Phase 1); here only its olean is imported and its axioms listed."""
    base = _mathlib_path_str() if mathlib else ""
    prefix = f"{base}:" if base else ""
    return _bwrap(run_dir, toolchain_root,
                  [binary, "Audit.lean"],
                  {"LEAN_PATH": f"/work:{prefix}{toolchain_root}/lib/lean"}, timeout,
                  mathlib=mathlib)


def _execute_leanchecker(checker_bin, run_dir, toolchain_root, timeout=60, mathlib=False):
    """Re-checks the olean with `leanchecker` in a SEPARATE process (defense against a compromised
    elaborator, Fable ruling). LEAN_PATH points to the run_dir (/work) + Init of the toolchain, and
    PATH includes the toolchain's bin/ (leanchecker invokes `lean` as an external process)."""
    bin_dir = os.path.dirname(checker_bin)
    base = _mathlib_path_str() if mathlib else ""
    prefix = f"{base}:" if base else ""
    return _bwrap(run_dir, toolchain_root,
                  [checker_bin, "Proof"],
                  {"LEAN_PATH": f"/work:{prefix}{toolchain_root}/lib/lean",
                   "PATH": f"{bin_dir}:/usr/bin:/bin"}, timeout, mathlib=mathlib)


def _parsear_axiomas(output, name):
    """Extracts the axiom list from `#print axioms {nombre}`. Returns None if there is no line
    (fail-closed: it could have been truncated with #exit or the audit not run).

    It binds to the theorem NAME (not to any `#print axioms`): an injection of
    `#print axioms <clean_name>` must not hijack the audit (finding of the adversarial
    suite)."""
    if not output:
        return None
    marcador = f"'{name}'"
    for line in output.splitlines():
        line = line.strip()
        if marcador not in line:
            continue
        if "does not depend on any axioms" in line:
            return []
        if "depends on axioms:" in line:
            i = line.find("[")
            j = line.find("]")
            if i != -1 and j != -1 and j > i:
                inner = line[i + 1:j].strip()
                if not inner:
                    return []
                return [a.strip() for a in inner.split(",") if a.strip()]
            return None
    return None


def _sanitize_test(test_value):
    """Rejects injection of top-level commands/declarations in the PROOF (defense in depth).

    The harness writes `theorem {nombre} : {enunciado} := {prueba}`; the proof MUST be a
    term or a `by` block. A line starting with `#` (command) or with a declaration
    keyword ends the theorem and can run commands in the sandbox or hijack
    `#print axioms` (adversarial suite: `by sorry\n\n#print axioms True.intro` faked DEMOSTRADO).
    Returns (ok, motivo)."""
    for line in test_value.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            return False, f"comando top-level inyectado en la prueba: {s.split()[0]}"
        prim = s.split()[0]
        if prim in DECLARACIONES_TOP_LEVEL:
            return False, f"declaración top-level inyectada en la prueba: {prim}"
    # metaprogramming/unsafe: runs code in the elaborator without declaring top-level.
    for tok in TOKENS_METAPROGRAMACION:
        if tok in test_value:
            return False, f"metaprogramación/unsafe no permitido en la prueba: {tok}"
    return True, ""


# ── gVisor sandbox (runsc) — memory limit by cgroup (systemd), Fable ruling ──
# gVisor does NOT apply linux.resources.memory.limit (only accounting, see IMPLEMENTACION_gvisor_sandbox.md).
# The REAL memory limit is `MemoryMax` in the systemd unit `hcma-lean-sandbox.service` (cgroup).
GVISOR_BUNDLE = os.path.join(SCRIPTS, "..", "gvisor", "bundle-lean")
GVISOR_WORK = "/var/lib/hcma-lean/work"


def lean_runsc_available():
    """Is the gVisor Lean bundle ready AND can this process run runsc (root)?

    In production the MONITOR (root) runs it via `hcma-lean-sandbox.service` (MemoryMax=cgroup).
    In dev (non-root) it returns False and the bwrap sandbox is used. runsc needs root to mount
    namespaces/sandbox; the agent's connector (non-root) does NOT invoke it directly."""
    if os.geteuid() != 0:
        return False
    if shutil.which("runsc") is None:
        return False
    return (os.path.exists(GVISOR_BUNDLE + "/config.json")
            and os.path.isdir(GVISOR_BUNDLE + "/rootfs/opt/lean/bin"))


_RUNSC_LOCK = threading.Lock()
_RUNSC_SEQ = itertools.count(1)


def _execute_runsc(run_dir, timeout=60):
    """Runs the gVisor bundle SERIALIZADO (GVISOR_WORK es un dir fijo compartido), con un ID de
    contenedor `runsc` único por corrida, y limpiando GVISOR_WORK en `finally` (issue #225)."""
    # Gate VCS centralizado (fail-closed): misma decisión que bwrap/microVM. Sin esto el camino
    # gVisor/runsc era un bypass del gate (red-team #179 objetivo 3).
    vcs.execution_gate()
    cid = "hcma-lean-sandbox-%d-%d" % (os.getpid(), next(_RUNSC_SEQ))
    with _RUNSC_LOCK:
        try:
            os.makedirs(GVISOR_WORK, exist_ok=True)
        except OSError:
            pass
        try:
            # empezar limpio: borrar residuos de una corrida previa (evita olean stale)
            for f in ("Proof.lean", "Proof.olean"):
                try:
                    os.unlink(os.path.join(GVISOR_WORK, f))
                except OSError:
                    pass
            shutil.copy(os.path.join(run_dir, "Proof.lean"),
                        os.path.join(GVISOR_WORK, "Proof.lean"))
            cmd = ["runsc", "--network=none", "run", "--bundle", GVISOR_BUNDLE, cid]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            # copiar el .olean de vuelta a run_dir BAJO el lock (el caller lo consume tras el return)
            if r.returncode == 0:
                shutil.copy(os.path.join(GVISOR_WORK, "Proof.olean"),
                            os.path.join(run_dir, "Proof.olean"))
            return r
        finally:
            # limpieza best-effort: si `runsc run` venció por TimeoutExpired (o falló), forzar el
            # borrado del contenedor para no dejar el estado de gVisor colgando; si terminó bien,
            # `runsc delete` remueve el estado del contenedor ya salido.
            try:
                subprocess.run(["runsc", "delete", "--force", cid],
                               capture_output=True, text=True, timeout=30)
            except Exception:
                pass
            # borrar SOLO el contenido de GVISOR_WORK, no el directorio que monta config.json.
            for f in ("Proof.lean", "Proof.olean"):
                try:
                    os.unlink(os.path.join(GVISOR_WORK, f))
                except OSError:
                    pass


def _microvm_available():
    """¿Se puede correr la verificación en la microVM Firecracker?

    Requiere root (firecracker + bind de UDS) + kernel + imagen del toolchain. El guest es
    core-Lean (sin Mathlib), así que un `import Mathlib` NO usa este camino (fallback a bwrap)."""
    if os.geteuid() != 0:
        return False
    if shutil.which("firecracker") is None:
        return False
    _img = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "..", "firecracker", "rootfs-lean.ext4")
    return (os.path.exists("/var/lib/hcma-firecracker/vmlinux")
            and os.path.exists(_img))


def _lean_connector_microvm(name, enunciado, test, context, content):
    """Verificación formal en la microVM: el guest corre las 3 fases (compile + axiom audit +
    leanchecker) dentro de Firecracker; el HOST decide (axiomas ⊆ permitidos, sorries).

    La imagen del toolchain está pineada por hash (`LEAN_IMAGE_SHA256`, sha256 de
    architecture/firecracker/rootfs-lean.ext4). El supervisor verifica fail-closed que el .ext4
    físico coincide antes de arrancar la VM."""
    import uuid
    _fc = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "firecracker")
    if _fc not in __import__("sys").path:
        __import__("sys").path.insert(0, _fc)
    from tool_supervisor import ToolSupervisor

    sv = ToolSupervisor()
    r = sv.run_task(
        task_id=uuid.uuid4().hex,
        tool="lean",
        input_data={"contenido": content, "nombre": name},
        image=LEAN_IMAGE_SHA256,
        timeout_ms=120000,
    )
    if r.get("estado") != "ok":
        return _res(SANDBOX_UNAVAILABLE,
                    f"microVM no completó: {r.get('estado')} {r.get('motivo') or ''}".strip())

    result = r.get("resultado", {})
    sorries = result.get("sorries", False)
    axiomas = result.get("axiomas")
    recheck_ok = result.get("recheck_ok", False)

    if sorries:
        return _res(KERNEL_REJECTED, "prueba con 'sorry' (placeholder, no es una demostración)",
                    axiomas=axiomas)
    if axiomas is None:
        return _res(AUDIT_FAILED, "auditoría de axiomas no produjo resultado (fail-closed)")
    no_permitidos = [a for a in axiomas if a not in AXIOMAS_PERMITIDOS]
    if no_permitidos:
        return _res(AXIOMAS_NO_PERMITIDOS, f"axiomas no permitidos: {no_permitidos}",
                    axiomas=axiomas)
    if not recheck_ok:
        return _res(RECHECK_FAILED, "leanchecker no re-verificó el olean (elaborador no confiable)")

    obs = {
        "nombre": name,
        "hash_enunciado": _hash(enunciado),
        "hash_prueba": _hash(test),
        "hash_contexto": _hash(context) if context else "",
        "axiomas": axiomas,
        "toolchain": "microVM (rootfs-lean.ext4)",
        "sandbox": "firecracker",
        "isolation": _isolation_level("firecracker"),
        "pin": LEAN_IMAGE_SHA256,
        "recheck": "leanchecker",
    }
    return {"ok": True, "estado": DEMOSTRADO, "axiomas": axiomas, "detalle": "demostrado",
            "herramienta": "lean", "observables": obs}


def _resolve_sandbox(isolation, mathlib):
    """Devuelve (sandbox, error). sandbox ∈ {firecracker, runsc, bwrap}; error=None si ok.

    `isolation` (de `verifier_config.isolation`) fuerza un aislamiento concreto y es fail-closed SIN
    downgrade silencioso: pedir `microvm` sin microVM disponible NO cae a gvisor/bwrap. None = auto.
    """
    if isolation is None:
        if not mathlib and _microvm_available():
            return "firecracker", None
        if lean_runsc_available():
            return "runsc", None
        if lean_sandbox_available():
            return "bwrap", None
        return None, "no hay sandbox (ni microVM ni bwrap ni runsc/gVisor) disponible"
    if isolation == "reject":
        return None, "verifier_isolation_reject"
    if isolation == "microvm":
        if mathlib:
            return None, "isolation microvm no soporta Mathlib (import Mathlib en contexto)"
        if not _microvm_available():
            return None, "isolation microvm no disponible (sin root/firecracker/imagen)"
        return "firecracker", None
    if isolation == "gvisor":
        if not lean_runsc_available():
            return None, "isolation gvisor no disponible (sin root/runsc/bundle)"
        return "runsc", None
    if isolation == "bwrap":
        if not lean_sandbox_available():
            return None, "isolation bwrap no disponible"
        return "bwrap", None
    return None, f"isolation desconocido: {isolation}"


def _isolation_level(sandbox):
    """Nivel de aislamiento (vocabulario de `verifier_config.isolation`) del mecanismo dado.

    `observables.sandbox` reporta el mecanismo (firecracker/runsc/bwrap); `observables.isolation`
    reporta el NIVEL (microvm/gvisor/bwrap) para que `meta.isolation` use el MISMO vocabulario que
    `verifier_config.isolation` (una consulta de auditoría compara `meta.isolation == config.isolation`
    sin mapeo).
    """
    return {"firecracker": "microvm", "runsc": "gvisor", "bwrap": "bwrap"}.get(sandbox, sandbox)


def lean_connector(artifacto, isolation=None):
    """`artifacto` = {enunciado, prueba, nombre, contexto?}.

    - `contexto` (OPTIONAL): TRUSTED prelude of definitions/lemmas (approved source, NOT from the LLM).
      Allows verifying a 'development' (definitions + lemmas + theorem), not just a loose theorem.
    - `enunciado`: TRUSTED Lean proposition (comes from an approved source, NOT from the LLM in the same
      call). The harness asserts it, so the LLM cannot weaken it (P0-1).
    - `prueba`: the LLM's demonstration (term or `by ...` block). It is the ONLY untrusted part.
    - `nombre`: theorem name.

    Returns {ok, estado, axiomas, detalle, ...}. Only `DEMOSTRADO` (ok=True) is a proof.

    `isolation` (de `verifier_config.isolation`): fuerza el aislamiento `microvm`/`gvisor`/`bwrap`
    fail-closed SIN downgrade silencioso; `None` = auto-selección (legacy). `observables.sandbox`
    reporta el aislamiento EFECTIVAMENTE ejecutado (`firecracker`/`runsc`/`bwrap`)."""
    if not isinstance(artifacto, dict):
        return _res(SANDBOX_UNAVAILABLE, "artifacto inválido")

    context = (artifacto.get("contexto") or "").strip()

    # Mathlib is enabled if the (trusted) CONTEXTO imports it. The LLM cannot inject it:
    # it only contributes the `prueba`; `contexto`/`enunciado` come from an approved source.
    mathlib = "import Mathlib" in context
    enunciado = (artifacto.get("enunciado") or "").strip()
    test = (artifacto.get("prueba") or "").strip()
    name = (artifacto.get("nombre") or "teorema").strip()

    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_'.]{0,127}", name):
        return _res(KERNEL_REJECTED, f"nombre de teorema inválido: {name!r}")

    if not enunciado:
        return _res(STATEMENT_MISMATCH, "enunciado vacío (fuente confiable obligatoria)")
    if not test:
        return _res(KERNEL_REJECTED, "prueba vacía")

    ok_test, reason = _sanitize_test(test)
    if not ok_test:
        return _res(KERNEL_REJECTED, reason)

    # The statement is TRUSTED, but defense in depth: it cannot be a declaration nor
    # inject top-level commands. (It is an authority assertion, not a sandbox.)
    if "theorem" in enunciado.lower() or ":=" in enunciado or "\n#" in enunciado:
        return _res(STATEMENT_MISMATCH, "enunciado con forma inválida (no es una proposición)")

    # Statement binding: the harness writes `theorem {nombre} : {enunciado} := {prueba}`.
    content = (context + "\n\n") if context else ""
    content += f"theorem {name} : {enunciado} :=\n  {test}\n"

    # Selección de sandbox. Si `isolation` (de verifier_config) está fijado, se respeta fail-closed
    # SIN downgrade silencioso (microVM → gvisor/bwrap no se permite). None = auto-selección (legacy).
    sandbox, iso_err = _resolve_sandbox(isolation, mathlib)
    if iso_err:
        return _res(SANDBOX_UNAVAILABLE, iso_err)
    if sandbox == "firecracker":
        return _lean_connector_microvm(name, enunciado, test, context, content)

    runsc_ok = (sandbox == "runsc")
    bwrap_ok = (sandbox == "bwrap")
    if not runsc_ok and not bwrap_ok:
        return _res(SANDBOX_UNAVAILABLE,
                    "no hay sandbox (ni microVM ni bwrap ni runsc/gVisor) disponible: "
                    "verificación formal fail-closed")

    # only for the bwrap path the host binary is resolved (the gVisor bundle already brings it inside).
    # It is ALWAYS resolved for the audit/re-check (Phases 2-3), which run in bwrap outside the VM.
    binary = _lean_bin_real()
    if binary is None:
        return _res(TOOL_MISSING,
                    "lean no está instalado (elan which lean no resolvió). "
                    "Instalación: curl https://raw.githubusercontent.com/leanprover/elan/master/"
                    "elan-init.sh -sSf | sh")

    # Pin de versión (fail-closed) en el camino host (bwrap/runsc): detecta drift de elan
    # (p. ej. default movido a 4.37.0). La microVM ya está cubierta por LEAN_IMAGE_SHA256.
    ok_v, detail_v = check_version(LEAN_VERSION, [binary, "--version"])
    if not ok_v:
        return _res(SANDBOX_UNAVAILABLE, f"versión de Lean no coincide: {detail_v}")

    run_dir = tempfile.mkdtemp(prefix="hcma_lean_")
    # Phase 1: Proof.lean (context + theorem + proof), WITHOUT `#print axioms`. The LLM only contributes
    # `prueba`; enunciado/contexto are trusted.
    with open(os.path.join(run_dir, "Proof.lean"), "w", encoding="utf-8") as f:
        f.write(content)

    # Phase 2 (file): Audit.lean = import Proof + #print axioms. 100% HCMA, WITHOUT the LLM's code.
    with open(os.path.join(run_dir, "Audit.lean"), "w", encoding="utf-8") as f:
        f.write(f"import Proof\n#print axioms {name}\n")

    try:
        r = _execute_runsc(run_dir) if runsc_ok else _execute_sandbox(binary, run_dir, mathlib=mathlib)
    except subprocess.TimeoutExpired:
        shutil.rmtree(run_dir, ignore_errors=True)
        return _res(TIMEOUT, "timeout de verificación (60s)")

    if r.returncode != 0:
        shutil.rmtree(run_dir, ignore_errors=True)
        return _res(KERNEL_REJECTED, (r.stderr or r.stdout or "error de type-checking").strip()[:500])

    # (issue #225) el .olean ya se copió de vuelta a run_dir dentro de _execute_runsc (bajo lock).

    # Phase 2 (execution): audit in a SEPARATE process (bwrap), without the LLM's code.
    try:
        ra = _execute_audit(binary, run_dir, _toolchain_root(binary), mathlib=mathlib)
    except subprocess.TimeoutExpired:
        shutil.rmtree(run_dir, ignore_errors=True)
        return _res(TIMEOUT, "timeout de auditoría de axiomas (60s)")

    output = (ra.stdout or "") + "\n" + (ra.stderr or "")
    axiomas = _parsear_axiomas(output, name)

    if ra.returncode != 0:
        shutil.rmtree(run_dir, ignore_errors=True)
        return _res(AUDIT_FAILED,
                    "la auditoría no pudo leer el olean (import Proof falló): "
                    + (ra.stderr or ra.stdout or "audit fail").strip()[:300], axiomas=axiomas)

    if axiomas is None:
        shutil.rmtree(run_dir, ignore_errors=True)
        return _res(AUDIT_FAILED,
                    "la auditoría de axiomas no produjo resultado (posible #exit/truncado): fail-closed",
                    axiomas=None)

    no_permitidos = [a for a in axiomas if a not in AXIOMAS_PERMITIDOS]
    if no_permitidos:
        shutil.rmtree(run_dir, ignore_errors=True)
        return _res(AXIOMAS_NO_PERMITIDOS,
                    f"axiomas no permitidos: {no_permitidos}", axiomas=axiomas)

    # Independent re-check of the olean with leanchecker (Fable ruling: defense against a
    # compromised elaborator). Only for the bwrap path; the runsc/gVisor path would do it in a
    # second invocation of the container (pending production).
    recheck = "leanchecker"
    if not runsc_ok:
        checker_bin = _leanchecker_bin_real()
        if checker_bin is None:
            shutil.rmtree(run_dir, ignore_errors=True)
            return _res(TOOL_MISSING, "leanchecker no resuelto (re-chequeo imposible)")
        try:
            rc = _execute_leanchecker(checker_bin, run_dir, _toolchain_root(binary), mathlib=mathlib)
        except subprocess.TimeoutExpired:
            shutil.rmtree(run_dir, ignore_errors=True)
            return _res(TIMEOUT, "timeout del re-chequeo leanchecker (60s)")
        if rc.returncode != 0:
            shutil.rmtree(run_dir, ignore_errors=True)
            return _res(RECHECK_FAILED,
                        "leanchecker no re-verificó el olean (elaborador no confiable): "
                        + (rc.stderr or rc.stdout or "recheck fail").strip()[:300])

    shutil.rmtree(run_dir, ignore_errors=True)
    obs = {
        "nombre": name,
        "hash_enunciado": _hash(enunciado),
        "hash_prueba": _hash(test),
        "hash_contexto": _hash(context) if context else "",
        "axiomas": axiomas,
        "toolchain": binary or (GVISOR_BUNDLE + "/rootfs/opt/lean/bin/lean"),
        "sandbox": "runsc" if runsc_ok else "bwrap",
        "isolation": _isolation_level("runsc" if runsc_ok else "bwrap"),
        "pin": LEAN_VERSION,
        "recheck": recheck,
    }
    return {"ok": True, "estado": DEMOSTRADO, "axiomas": axiomas, "detalle": "demostrado",
            "herramienta": "lean", "observables": obs}


def _res(current_state, detail, axiomas=None):
    return {"ok": False, "estado": current_state, "axiomas": axiomas, "detalle": detail,
            "herramienta": "lean"}


if __name__ == "__main__":
    import json
    print("sandbox disponible:", lean_sandbox_available())
    print("binario real:", _lean_bin_real())
    r = lean_connector({
        "nombre": "demo_comm",
        "enunciado": "∀ p q : Prop, p ∧ q → q ∧ p",
        "prueba": "fun p q h => And.intro h.right h.left",
    })
    print(json.dumps(r, ensure_ascii=False, indent=2))
