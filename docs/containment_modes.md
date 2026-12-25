# HCMA — Modos de contención y el contrato "agente propone / plano confiable ejecuta"

**Estado:** nota de auditoría — corrige una objeción recurrente de reviewers externos y fija por
escrito el contrato de confianza.
**Fecha:** 2026-12-05

## Propósito

Un reviewer externo repitió (con un error factual) que "si sacás la microVM, el agente y las tools
comparten el mismo proceso/UID". Este documento fija lo que el código realmente hace y deja el
contrato por escrito para que la objeción no vuelva a aparecer.

## El contrato (lo que el código ya cumple)

```
agente (no confiable) --propose(op)--> monitor (único escritor) --si ok--> tool / write
                       <-- resultado / rechazo --
```

El agente es un **cliente fino** que NUNCA importa el store ni las tools:

- `architecture/scripts/agent_client.py:11` — *"The agent PROPOSES operations; the monitor DECIDES.
  The agent never touches the store."*
- `agent_client.py:21` — solo importa `monitor_ipc` (framing del cliente).
- `agent_client.py:23` — abre el fd heredado (`HCMA_AGENT_FD`, default 3), sin ruta ni conexión
  por nombre.

## Dónde corren realmente las tools (por lectura)

| Tool | Ejecuta en | Sandbox de ejecución | Evidencia |
|---|---|---|---|
| Calculator | Gateway (`hcma-dashboard`, plano de gobernanza) | subprocess + RLIMIT_CPU/AS + AST allowlist | `llm_gateway.py:1667,1692,1778`; `calculator.py:201-209` |
| Skills | plano confiable (`skill_lib`) | subprocess + RLIMIT_CPU/AS | `skill_lib.py:171,210-211,218` |
| Verificadores (work/Lean) | plano confiable / sandbox dedicado | `bwrap` (`run_sandboxed`) · gVisor (`runsc`, cgroup) · microVM (Firecracker, `tool_supervisor`) — fail-closed | `lean_verifier.py`; `hcma-lean-sandbox.service`; `tool_isolation.md` |

El monitor **no ejecuta** el calculator; **persiste** el resultado ya calculado de forma
determinista, exigiendo lineage (un cálculo sin `derived_from` no se auto-certifica):

- `monitor_facade.py:421` `_op_write_calculation` → `memory.write(..., source="calculadora",
  verified=True, derived_from=...)`.

Y el agente **ni siquiera puede invocar** ese op:

- `monitor_multiplex.py:68` — `escribir_calculo` ∈ `GOVERNANCE_OPS` (solo humano).
- `monitor_multiplex.py:92-96` — `AGENT_OPS` = `leer_clave`, `propuesta_write`, `estado`,
  `pedir_autorizacion`, `registrar_evidencia`, `registrar/tomar/resolver/fallar_tarea`,
  `tareas_ready`, `pedir_egreso`, `solicitar_herramienta`. **No** hay calculator, skill, verifier
  ni `escribir_calculo`.

## Corrección al reviewer

La frase "si sacás la microVM, el agente y las tools comparten proceso/UID" es **falsa**:

1. El agente ya es un proceso separado (`agent_client.py`), independiente de cómo se lo aisle.
2. Las tools ya corren en el plano confiable (gateway/monitor/skill_lib), en subprocess con RLIMIT.
3. "Sacar Firecracker" solo cambia el **backend de contención** del agente (gVisor → bwrap/seccomp),
   no la separación de procesos. El riesgo de "compartir proceso" es el **Modo C** (library-only),
   que es explícitamente un anti-patrón — no el estado actual.

Único matiz honesto en el que el reviewer tiene razón: el calculator corre en el **gateway**
(`llm_gateway.py`), no en el **monitor**. Es seguro hoy porque el gateway es localhost/VPN (plano de
gobernanza); si algún día el gateway se expone, la ejecución del calculator debe moverse
estrictamente detrás del monitor. El invariante ("el agente propone, el plano confiable ejecuta") se
conserva igual.

## Tres modos de contención

| Modo | Aislamiento del agente | Tools | Garantías que conserva | Para quién |
|---|---|---|---|---|
| **A — Full** | Firecracker + vsock (rootfs RO, sin red, UID 101) | vía monitor/gateway | I1–I13 + gate + quorum + hardware boundary + detección eBPF | producción, threat model alto |
| **B — Process sandbox** | proceso separado + bwrap/seccomp/landlock/RLIMIT, sin KVM | vía monitor/gateway (idéntico contrato) | I1–I13 + gate + quorum (sin hardware boundary ni eBPF) | lab / CI sin virtualización |
| **C — Library-only** | mismo proceso | deshabilitadas, o solo memoria read-only | solo el store (sin side-effects) | prototipo de memoria |

**Regla de honestidad:** C no se vende como A. B no hereda las garantías de hardware de A, pero
conserva TODA la tesis de memoria gobernada (I1–I13, gate, quorum) porque esa tesis **no** depende
de KVM.

## Modo B ya implementado (launcher bwrap)

`agent_launcher.py` soporta dos backends (selección por `HCMA_AGENT_BACKEND`, default `runsc`):

- `runsc` — gVisor (legacy), sin cambios.
- `bwrap` — **Modo B**: `lanzar_bwrap()` lanza `agent_client.py` bajo `bwrap --unshare-all`
  (user+pid+net+ipc+uts+mount) con `--uid 101 --gid 981 --cap-drop ALL`, binds read-only de
  `/usr /bin /sbin /lib /lib64 /etc`, `/proc` `/dev` `/tmp` (tmpfs), y bindea **solo** el IPC
  client + el entrypoint del agente (nunca el store ni los módulos del monitor). RLIMITs
  (CPU/AS/FSIZE/NOFILE/NPROC) espejo del bundle gVisor, vía `preexec_fn`. El socket ya conectado
  se pasa como fd 3 (mismo contrato que `runsc -pass-fd`).

Uso:

```sh
HCMA_AGENT_BACKEND=bwrap python3 architecture/scripts/agent_launcher.py
# opcional: HCMA_AGENT_ENTRYPOINT=agent_task.py  (benign ngspice task)
```

Verificado end-to-end (`test_agent_launcher_bwrap.py`): el agente corre bajo bwrap (UID 101, sin
red, sin caps) y sus ops (`estado` + `propuesta_write`) llegan al monitor por fd 3 → `0 FAIL`.

Nota de alcance: bwrap da **namespaces + mounts + cap-drop**; NO da el seccomp syscall-filter ni
landlock del kernel (capas adicionales que se pueden sumar sobre este launcher). No hereda las
garantías de hardware de Firecracker.

## Checklist de lo que ya es cierto

- [x] Agente = cliente fino, sin import del store ni de tools (`agent_client.py:11,21`).
- [x] Monitor = daemon separado con allowlist por canal (`monitor_multiplex.py:40,92`).
- [x] Calculator/skills = subprocess + RLIMIT, fuera del agente (`calculator.py:209`, `skill_lib.py:218`).
- [x] El agente no puede invocar `escribir_calculo` (governance-only, `monitor_multiplex.py:68`).
- [x] Launcher "Modo B" (bwrap) implementado + testeado end-to-end (`agent_launcher.py`, `test_agent_launcher_bwrap.py`).
