#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""audit_tcb.py — Deterministic TCB inspector, live AST line resolver, and anti-drift gate.

Designed for external human auditors (stdlib only, zero third-party dependencies):
  1. Prints the exact Trusted Computing Base (TCB) inventory, code SLOC, SHA-256 digests, and
     verifies per-module size budgets (<= 1,000 LOC across all TCB and modularized production files).
  2. Resolves LIVE file + exact line spans (`file:Lstart-Lend`) via Python `ast` and `HCMA.lean`
     for every formal transition (`T-Write`..`T-BatchPromote`, `T6`) and invariant (`I1`..`I13`),
     eliminating stale hardcoded line numbers in audit documentation.
  3. Verifies structural security boundaries (`--check`):
     - Channel disjointness (`AGENT_OPS`, `GOVERNANCE_OPS`, `WATCHER_OPS`).
     - Physical channel isolation: 100% of `AGENT_OPS` handlers live directly in `monitor_facade.py`
       (never in governance mixins), and 0% of `GOVERNANCE_OPS` handlers live in `monitor_facade.py`.
     - SQLite defense-in-depth triggers and `CHECK`/`UNIQUE` constraints in `_sqlite_schema.py`.
     - Lean 4 formal spec integrity: all mapped theorems exist, zero `sorry`, only the single
       declared cryptographic hypothesis (`axiom hashFn_injective`), and `hash_lean` in
       `spec/lean/HCMA.ratifications.json` matches `SHA-256(spec/lean/HCMA.lean)`.
     - Documentation anchor integrity: every `path.py::Symbol` anchor in `docs/AUDITOR_GUIDE.md`,
       `docs/transitions_pseudocode.md`, and `docs/refinement.md` resolves in the live AST.

Usage:
  python3 tools/audit_tcb.py            # human-readable TCB map + live line numbers + checks
  python3 tools/audit_tcb.py --check    # exit 0 if all boundaries/anchors/budgets hold, else 1
  python3 tools/audit_tcb.py --json     # machine-readable JSON report
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
MAX_MODULE_LOC = 1000

# Explicit TCB inventory: every Python module that enforces I1-I13, T6, epochs, signatures, or
# the 4-channel monitor RPC boundary.
TCB_MODULES: list[tuple[str, str]] = [
    ("hcma/_core/sqlite_memory.py", "Core TCB transitions (T-Write, T-Consume, T-Promote, T-Retract, T-Delete, I1-I13)"),
    ("hcma/_core/_sqlite_schema.py", "SQLite DDL + defense-in-depth triggers (I1, I4, I11)"),
    ("hcma/_core/_sqlite_verify.py", "Hash-chain replay (`verify`) + external signed anchor (I1, I3, I4, I6, I7, I9, I10)"),
    ("hcma/_core/_sqlite_quorum.py", "Validator pubkey registry + multisignature quorum & spec ratification"),
    ("hcma/_core/_sqlite_staging.py", "Staging switchboard + atomic `promote_batch`"),
    ("hcma/_core/_sqlite_search.py", "Scoped FTS5 reads (`I9`), aliases, and point lookups"),
    ("hcma/_core/_sqlite_helpers.py", "Normalization, scope SQL (`I9`), sentinel (`I12`), HMAC denylist (`I13`)"),
    ("hcma/_core/hcma_recall.py", "Deterministic lexical recall gate (`T6`)"),
    ("hcma/_core/agent_policy.py", "Reserved namespaces + homoglyph/invisible key guard"),
    ("hcma/_core/asymmetric_signature.py", "Domain-separated ML-DSA-44 / Ed25519 signatures"),
    ("hcma/_core/multisignatures.py", "Quorum vote signing & verification"),
    ("hcma/_core/public_anchor.py", "External append-only checkpoint anchor"),
    ("architecture/scripts/monitor_channels.py", "4-channel allowlists (`AGENT_OPS`, `GOVERNANCE_OPS`, `WATCHER_OPS`)"),
    ("architecture/scripts/monitor_facade.py", "Monitor fail-closed dispatcher + session budget + `AGENT_OPS` handlers"),
    ("architecture/scripts/_monitor_ops_base.py", "Shared `OpError` & governed incident action types"),
    ("architecture/scripts/_monitor_ops_memory_gov.py", "Human governance memory/ratification/revocation handlers"),
    ("architecture/scripts/_monitor_ops_incidents.py", "SOC incident lifecycle, governed actions, and host watcher handlers"),
    ("architecture/scripts/_monitor_ops_tools_mcp.py", "Human governance tool lifecycle & MCP catalog/ingestion handlers"),
    ("architecture/scripts/monitor_multiplex.py", "Multi-socket / vsock peer multiplexer & channel tagging"),
    ("architecture/scripts/action_governance.py", "Epoch- & session-bound single-use action authorization (`I8`)"),
    ("architecture/scripts/epoch.py", "Atomic `flock` + `fsync` monotonic epoch counter (`T-Epoch`, `I8`)"),
    ("architecture/scripts/safe_mode.py", "Automatic NORMAL -> DEGRADED / FROZEN state machine"),
    ("architecture/scripts/hcma_audit.py", "Independent read-only SQLite auditor (zero monitor imports)"),
]

# Non-TCB former monoliths also gated by MAX_MODULE_LOC so monoliths never regrow anywhere.
MODULARIZED_PERIMETER_GLOBS: tuple[str, ...] = (
    "architecture/dashboard/app.py",
    "architecture/dashboard/_app_*.py",
    "architecture/dashboard/llm_gateway.py",
    "architecture/dashboard/_gateway_*.py",
    "architecture/scripts/prototype.py",
    "architecture/scripts/_prototype_*.py",
)

# Canonical map of formal invariants & transitions -> Python symbol, Lean theorem, and adversarial test.
AUDIT_MATRIX: list[dict[str, str]] = [
    {
        "id": "I1",
        "name": "Single canonical authority",
        "symbol": "hcma/_core/sqlite_memory.py::HCMAMemorySQLite.write",
        "lean": "I1_single_authority_per_key",
        "test": "architecture/scripts/test_authority_invariant.py",
    },
    {
        "id": "I2",
        "name": "Monotonic version (no reuse)",
        "symbol": "hcma/_core/sqlite_memory.py::HCMAMemorySQLite.write",
        "lean": "I2_version_no_reuse",
        "test": "architecture/scripts/test_claims_dedup.py",
    },
    {
        "id": "I3",
        "name": "Tamper-evident SHA-256 hash chain",
        "symbol": "hcma/_core/sqlite_memory.py::HCMAMemorySQLite._append_log",
        "lean": "tamper_breaks_validity",
        "test": "architecture/benchmark/faults.py",
    },
    {
        "id": "I4",
        "name": "Append-only log + head pointer",
        "symbol": "hcma/_core/_sqlite_schema.py::_SQLiteSchemaMixin._create_schema",
        "lean": "chainHead_append",
        "test": "architecture/scripts/test_verify_integrity.py",
    },
    {
        "id": "I5",
        "name": "Single-use nonce CAS",
        "symbol": "hcma/_core/sqlite_memory.py::HCMAMemorySQLite.consume_authorization_atomically",
        "lean": "I5_nonce_at_most_once",
        "test": "architecture/scripts/test_ablation.py",
    },
    {
        "id": "I6",
        "name": "Nonce <-> hash-chain reconciliation",
        "symbol": "hcma/_core/_sqlite_verify.py::_SQLiteVerifyMixin.verify",
        "lean": "I6_detects_orphan_row",
        "test": "architecture/benchmark/faults.py",
    },
    {
        "id": "I7",
        "name": "Fact <-> log payload reconciliation",
        "symbol": "hcma/_core/_sqlite_verify.py::_SQLiteVerifyMixin.verify",
        "lean": "I7_payload_divergence_detected",
        "test": "architecture/scripts/test_verify_integrity.py",
    },
    {
        "id": "I8",
        "name": "Strict monotonic epoch binding",
        "symbol": "architecture/scripts/action_governance.py::current_authorization",
        "lean": "I8_epoch_binding",
        "test": "architecture/scripts/test_epoch_binding.py",
    },
    {
        "id": "I9",
        "name": "Private user scope isolation",
        "symbol": "hcma/_core/_sqlite_helpers.py::_scope_sql",
        "lean": "I9_no_foreign_private",
        "test": "architecture/dashboard/test_alcance_privado.py",
    },
    {
        "id": "I10",
        "name": "Claim identity per (key, author)",
        "symbol": "hcma/_core/sqlite_memory.py::HCMAMemorySQLite.write",
        "lean": "I10_distinct_authors_distinct",
        "test": "architecture/scripts/test_claims_dedup.py",
    },
    {
        "id": "I11",
        "name": "Untrusted source gating (chat/mcp/forecast/resp)",
        "symbol": "hcma/_core/_sqlite_schema.py::_SQLiteSchemaMixin._create_schema",
        "lean": "I11_agent_cannot_force",
        "test": "architecture/scripts/test_ingesta_mcp.py",
    },
    {
        "id": "I12",
        "name": "Sentinel non-knowledge rejection",
        "symbol": "hcma/_core/_sqlite_helpers.py::_is_sentinel",
        "lean": "I12_sentinel_rejected",
        "test": "architecture/scripts/test_authority_invariant.py",
    },
    {
        "id": "I13",
        "name": "HMAC revocation denylist + intent",
        "symbol": "hcma/_core/sqlite_memory.py::HCMAMemorySQLite._denylist_match",
        "lean": "I13_no_intent_revoked_rejected",
        "test": "architecture/scripts/test_similarity_denylist.py",
    },
    {
        "id": "T-Promote",
        "name": "Governed claim promotion with lineage",
        "symbol": "hcma/_core/sqlite_memory.py::HCMAMemorySQLite.promote_claim",
        "lean": "I_promote_makes_canonical",
        "test": "architecture/scripts/test_refinement_lean.py",
    },
    {
        "id": "T-Retract",
        "name": "Lineage-invalidating retraction",
        "symbol": "hcma/_core/sqlite_memory.py::HCMAMemorySQLite.retract",
        "lean": "retract_never_canonical",
        "test": "architecture/scripts/test_lineage.py",
    },
    {
        "id": "T-Delete",
        "name": "Transitive deletion + HMAC tombstones",
        "symbol": "hcma/_core/sqlite_memory.py::HCMAMemorySQLite.delete",
        "lean": "retractSubtree_allStaledReach",
        "test": "architecture/scripts/test_lineage_closure.py",
    },
    {
        "id": "T-BatchPromote",
        "name": "Atomic staging switchboard batch promotion",
        "symbol": "hcma/_core/_sqlite_staging.py::_SQLiteStagingMixin.promote_batch",
        "lean": "quorum_two_distinct",
        "test": "tests/test_switchboard_promote_batch.py",
    },
    {
        "id": "T-Epoch",
        "name": "Atomic flock+fsync epoch increment",
        "symbol": "architecture/scripts/epoch.py::increment_epoch",
        "lean": "I8_epoch_binding",
        "test": "architecture/scripts/test_epoch_binding.py",
    },
    {
        "id": "T6",
        "name": "Deterministic lexical recall gate",
        "symbol": "hcma/_core/hcma_recall.py::resolve",
        "lean": "T6_recall_puro_iff",
        "test": "architecture/scripts/test_recall_gate.py",
    },
    {
        "id": "Channel-ACL",
        "name": "Agent vs. Governance channel & namespace isolation",
        "symbol": "architecture/scripts/monitor_facade.py::MonitorFacade.request",
        "lean": "policy_agent_gov_disjoint",
        "test": "architecture/scripts/test_lean_differential.py",
    },
]

REQUIRED_SQL_TRIGGERS: tuple[str, ...] = (
    "facts_log_no_update",
    "facts_log_no_delete",
    "facts_chat_claimed_bi",
    "facts_chat_claimed_bu",
    "facts_resp_claimed_bi",
    "facts_resp_claimed_bu",
    "facts_forecast_claimed_bi",
    "facts_forecast_claimed_bu",
    "facts_mcp_claimed_bi",
    "facts_mcp_claimed_bu",
)

ANCHOR_DOCS: tuple[str, ...] = (
    "docs/AUDITOR_GUIDE.md",
    "docs/transitions_pseudocode.md",
    "docs/refinement.md",
)


def _count_lines(path: Path) -> tuple[int, int, str]:
    """Return (total_lines, code_sloc_excluding_blanks_comments_docstrings, sha256_hex)."""
    raw = path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    text = raw.decode("utf-8")
    lines = text.splitlines()
    docstring_lines: set[int] = set()
    try:
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if (
                isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                and node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                expr = node.body[0]
                for ln in range(expr.lineno, (expr.end_lineno or expr.lineno) + 1):
                    docstring_lines.add(ln)
    except SyntaxError:
        pass
    sloc = 0
    for idx, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith("#") or idx in docstring_lines:
            continue
        sloc += 1
    return len(lines), sloc, sha


def resolve_python_symbol(spec: str, root: Path = REPO_ROOT) -> tuple[int, int] | None:
    """Resolve `rel/path.py::Symbol` or `rel/path.py::Class.method` to 1-indexed `(start, end)`."""
    rel_path, _, qual = spec.partition("::")
    fpath = root / rel_path
    if not fpath.is_file() or not qual:
        return None
    tree = ast.parse(fpath.read_text(encoding="utf-8"))
    parts = qual.split(".")
    if len(parts) == 1:
        target = parts[0]
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == target:
                return (node.lineno, node.end_lineno or node.lineno)
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name) and t.id == target:
                        return (node.lineno, node.end_lineno or node.lineno)
        return None
    if len(parts) == 2:
        cls_name, attr_name = parts
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == cls_name:
                for sub in node.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub.name == attr_name:
                        return (sub.lineno, sub.end_lineno or sub.lineno)
                    if isinstance(sub, ast.Assign):
                        for t in sub.targets:
                            if isinstance(t, ast.Name) and t.id == attr_name:
                                return (sub.lineno, sub.end_lineno or sub.lineno)
    return None


def _lean_declarations(root: Path = REPO_ROOT) -> tuple[dict[str, int], list[str], list[int], str]:
    lean_path = root / "spec" / "lean" / "HCMA.lean"
    raw = lean_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    text = raw.decode("utf-8")
    decls: dict[str, int] = {}
    axioms: list[str] = []
    sorries: list[int] = []
    decl_re = re.compile(r"^(?:theorem|def|structure|inductive|opaque|axiom)\s+([A-Za-z0-9_']+)")
    for idx, line in enumerate(text.splitlines(), 1):
        code_only = line.split("--", 1)[0]
        m = decl_re.match(code_only.strip())
        if m:
            decls[m.group(1)] = idx
        if re.match(r"^axiom\s+", code_only.strip()):
            axioms.append(m.group(1) if m else code_only.strip())
        if re.search(r"\bsorry\b", code_only):
            sorries.append(idx)
    return decls, axioms, sorries, sha


def build_report(root: Path = REPO_ROOT) -> dict:
    errors: list[str] = []

    # 1. TCB + modularized perimeter LOC budgets
    tcb_rows = []
    total_loc = 0
    total_sloc = 0
    for rel, role in TCB_MODULES:
        p = root / rel
        if not p.is_file():
            errors.append(f"missing TCB module: {rel}")
            continue
        loc, sloc, sha = _count_lines(p)
        total_loc += loc
        total_sloc += sloc
        if loc > MAX_MODULE_LOC:
            errors.append(f"TCB module exceeds {MAX_MODULE_LOC} LOC budget: {rel} ({loc} LOC)")
        tcb_rows.append({"path": rel, "loc": loc, "sloc": sloc, "sha256_12": sha[:12], "role": role})

    perimeter_rows = []
    for pattern in MODULARIZED_PERIMETER_GLOBS:
        for p in sorted(root.glob(pattern)):
            rel = p.relative_to(root).as_posix()
            loc, sloc, _ = _count_lines(p)
            if loc > MAX_MODULE_LOC:
                errors.append(f"modularized module exceeds {MAX_MODULE_LOC} LOC budget: {rel} ({loc} LOC)")
            perimeter_rows.append({"path": rel, "loc": loc, "sloc": sloc})

    # 2. Channel disjointness & physical handler isolation in monitor_facade.py
    scripts_dir = str(root / "architecture" / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    import monitor_channels as mc
    import monitor_facade as mf

    disjoint_ag_gov = mc.AGENT_OPS.isdisjoint(mc.GOVERNANCE_OPS)
    disjoint_ag_wat = mc.AGENT_OPS.isdisjoint(mc.WATCHER_OPS)
    disjoint_gov_wat = mc.GOVERNANCE_OPS.isdisjoint(mc.WATCHER_OPS)
    if not (disjoint_ag_gov and disjoint_ag_wat and disjoint_gov_wat):
        errors.append("monitor_channels sets (AGENT_OPS, GOVERNANCE_OPS, WATCHER_OPS) are not pairwise disjoint")

    facade_tree = ast.parse((root / "architecture" / "scripts" / "monitor_facade.py").read_text(encoding="utf-8"))
    facade_direct_methods: set[str] = set()
    for node in facade_tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "MonitorFacade":
            for sub in node.body:
                if isinstance(sub, ast.FunctionDef):
                    facade_direct_methods.add(sub.name)

    for op_name in sorted(mc.AGENT_OPS):
        h_name = mf._OPERATION_HANDLERS.get(op_name)
        if h_name not in facade_direct_methods:
            errors.append(f"AGENT_OPS {op_name!r} handler {h_name!r} is not directly in monitor_facade.py")
    for op_name in sorted(mc.GOVERNANCE_OPS):
        h_name = mf._OPERATION_HANDLERS.get(op_name)
        if h_name in facade_direct_methods:
            errors.append(f"GOVERNANCE_OPS {op_name!r} handler {h_name!r} leaked into core monitor_facade.py")

    # 3. SQLite defense-in-depth triggers & constraints
    schema_text = (root / "hcma" / "_core" / "_sqlite_schema.py").read_text(encoding="utf-8")
    for trig in REQUIRED_SQL_TRIGGERS:
        if f"CREATE TRIGGER IF NOT EXISTS {trig}" not in schema_text:
            errors.append(f"missing SQLite defense-in-depth trigger in _sqlite_schema.py: {trig}")
    if "CREATE UNIQUE INDEX IF NOT EXISTS ux_auth ON facts(key) WHERE authority=1" not in schema_text:
        errors.append("missing partial unique index ux_auth in _sqlite_schema.py")
    if "CHECK (authority=0 OR (verified=1 AND stale=0))" not in schema_text:
        errors.append("missing I1 CHECK constraint in _sqlite_schema.py")

    # 4. Lean 4 spec + ratifications pin
    lean_decls, lean_axioms, lean_sorries, lean_sha = _lean_declarations(root)
    if lean_sorries:
        errors.append(f"HCMA.lean contains sorry at line(s): {lean_sorries}")
    if lean_axioms != ["hashFn_injective"]:
        errors.append(f"HCMA.lean unexpected axioms (expected only ['hashFn_injective']): {lean_axioms}")

    rat_path = root / "spec" / "lean" / "HCMA.ratifications.json"
    n_ratifications = 0
    if rat_path.is_file():
        rat_data = json.loads(rat_path.read_text(encoding="utf-8"))
        entries = rat_data.get("ratificaciones") or rat_data.get("entries") or []
        if isinstance(entries, dict):
            entries = list(entries.values())
        n_ratifications = len(entries)
        for item in entries:
            h_lean = item.get("hash_lean")
            if h_lean and h_lean != lean_sha:
                errors.append(f"ratification hash_lean mismatch vs spec/lean/HCMA.lean: {h_lean} != {lean_sha}")
                break

    # 5. Resolve live AST spans for AUDIT_MATRIX
    matrix_rows = []
    for row in AUDIT_MATRIX:
        span = resolve_python_symbol(row["symbol"], root)
        if span is None:
            errors.append(f"cannot resolve Python symbol in AUDIT_MATRIX: {row['symbol']}")
            py_loc = "MISSING"
        else:
            rel_file = row["symbol"].split("::", 1)[0]
            py_loc = f"{rel_file}:L{span[0]}-L{span[1]}"
        lean_line = lean_decls.get(row["lean"])
        if lean_line is None:
            errors.append(f"cannot resolve Lean declaration in HCMA.lean: {row['lean']}")
            lean_loc = "MISSING"
        else:
            lean_loc = f"spec/lean/HCMA.lean:L{lean_line}"
        if not (root / row["test"]).is_file():
            errors.append(f"missing test file in AUDIT_MATRIX: {row['test']}")
        matrix_rows.append({**row, "python_live": py_loc, "lean_live": lean_loc})

    # 6. Documentation anchor verification (`path/to/file.py::Symbol` in backticks)
    anchor_re = re.compile(r"`([A-Za-z0-9_./-]+\.py::[A-Za-z0-9_.]+)`")
    checked_anchors = 0
    for doc_rel in ANCHOR_DOCS:
        doc_path = root / doc_rel
        if not doc_path.is_file():
            errors.append(f"missing audit documentation file: {doc_rel}")
            continue
        txt = doc_path.read_text(encoding="utf-8")
        for m in anchor_re.finditer(txt):
            anchor = m.group(1)
            checked_anchors += 1
            if resolve_python_symbol(anchor, root) is None:
                errors.append(f"broken code anchor in {doc_rel}: `{anchor}`")

    return {
        "ok": len(errors) == 0,
        "max_module_loc_budget": MAX_MODULE_LOC,
        "tcb_summary": {
            "n_modules": len(tcb_rows),
            "total_loc": total_loc,
            "total_code_sloc": total_sloc,
            "lean_sha256": lean_sha,
            "lean_declarations": len(lean_decls),
            "lean_signed_ratifications": n_ratifications,
            "checked_doc_anchors": checked_anchors,
        },
        "tcb_modules": tcb_rows,
        "modularized_perimeter": perimeter_rows,
        "matrix": matrix_rows,
        "errors": errors,
    }


def _print_human(rep: dict) -> None:
    s = rep["tcb_summary"]
    print("=" * 98)
    print("HCMA — TRUSTED COMPUTING BASE (TCB) & LIVE AST AUDITOR MAP")
    print("=" * 98)
    print(
        f"TCB Python modules : {s['n_modules']} files | {s['total_loc']} total lines "
        f"({s['total_code_sloc']} code SLOC excl. comments/docstrings) | max budget <= {rep['max_module_loc_budget']} LOC/file"
    )
    print(
        f"Lean 4 formal spec : spec/lean/HCMA.lean (sha256={s['lean_sha256'][:16]}..., "
        f"{s['lean_declarations']} decls, {s['lean_signed_ratifications']} signed ratifications)"
    )
    print(f"Doc symbol anchors : {s['checked_doc_anchors']} verified against live AST")
    print("-" * 98)
    print(f"{'TCB Module':48s} {'LOC':>5s} {'SLOC':>5s}  {'SHA256':12s}  Role")
    print("-" * 98)
    for m in rep["tcb_modules"]:
        print(f"{m['path']:48s} {m['loc']:5d} {m['sloc']:5d}  {m['sha256_12']:12s}  {m['role']}")
    print("-" * 98)
    print(f"{'ID':14s} {'Live Python Enforcement (AST)':50s} {'Live Lean 4 Theorem'}")
    print("-" * 98)
    for r in rep["matrix"]:
        print(f"{r['id']:14s} {r['python_live']:50s} {r['lean_live']} ({r['lean']})")
    print("-" * 98)
    if rep["ok"]:
        print("AUDIT GATE: PASS (0 monolith violations, 0 channel leaks, 0 broken doc/Lean/SQL anchors)")
    else:
        print(f"AUDIT GATE: FAIL ({len(rep['errors'])} issue(s)):")
        for err in rep["errors"]:
            print(f"  - {err}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="HCMA TCB inspector and anti-drift verifier.")
    ap.add_argument("--check", action="store_true", help="Fail with exit code 1 on any budget/anchor/boundary violation.")
    ap.add_argument("--json", action="store_true", help="Emit JSON report to stdout.")
    args = ap.parse_args(argv)

    rep = build_report(REPO_ROOT)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        _print_human(rep)
    if args.check and not rep["ok"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
