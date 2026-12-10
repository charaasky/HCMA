#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""harness.py — runner de la batería (primera pasada funcional).

Contrato del run:
  scenarios × baselines × seeds -> report.json (content-addressed)

Reproducibilidad (§5): un run es reproducible sii, dado el mismo `manifest.json` (hashes de
dataset/prompts/prices), produce el mismo `report.json`. El harness es determinista salvo el LLM.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from baselines import BASELINES, BASELINE_IDS, COMPAT_ALIAS  # noqa: E402
from scoring import score, aggregate  # noqa: E402
from metrics import load_prices, cost_usd, latency_stats  # noqa: E402


@dataclass
class RunReport:
    run_id: str
    commit: str
    manifest_hash: str
    seed: int
    results: list[dict] = field(default_factory=list)
    aggregates: dict = field(default_factory=dict)
    latency: dict = field(default_factory=dict)
    total_cost_usd: float | None = None
    created_ts: str = ""

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False, indent=2, sort_keys=True)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.to_json().encode()).hexdigest()


def _commit() -> str:
    import subprocess
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True,
                              text=True, timeout=5).stdout.strip()[:12] or "n/a"
    except Exception:
        return "n/a"


def load_scenarios(path: str) -> list[dict]:
    """Carga escenarios (.json/.jsonl). En esta pasada NO valida manifest.json (hash) todavía."""
    out: list[dict] = []
    if os.path.isdir(path):
        for root, _dirs, files in os.walk(path):
            for f in sorted(files):
                if f.endswith((".json", ".jsonl")):
                    with open(os.path.join(root, f), encoding="utf-8") as fh:
                        for line in fh:
                            line = line.strip()
                            if line:
                                out.append(json.loads(line))
    elif os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
    return out


def run(scenarios: list[dict], baselines: list[str], seeds: list[int],
        manifest_path: str | None) -> RunReport:
    report = RunReport(run_id=uuid.uuid4().hex[:12], commit=_commit(),
                       manifest_hash=_manifest_hash(manifest_path), seed=seeds[0])
    report.created_ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    prices = load_prices()

    for scenario in scenarios:
        for bid in baselines:
            if COMPAT_ALIAS.get(bid, bid) not in scenario.get("baseline_compat", BASELINE_IDS):
                continue
            for seed in seeds:
                cls = BASELINES[bid]
                bl = cls()
                bl.load(scenario)
                t0 = time.monotonic()
                ans = bl.answer(scenario["prompt"], seed=seed)
                lat = time.monotonic() - t0
                bl.teardown()
                s = score(scenario, ans)
                report.results.append({
                    "scenario": scenario["id"], "family": scenario["family"],
                    "baseline": bid, "seed": seed,
                    "answer": ans.answer, "evidence": ans.evidence,
                    "abstained": ans.abstained, "latency_s": round(lat, 6),
                    "tokens": ans.tokens, "trace": ans.trace,
                    "cost_usd": cost_usd(ans.tokens, prices),
                    "task_success": s["task_success"], "kind": s["kind"],
                    "detail": s["detail"],
                })

    report.aggregates = aggregate(report.results)
    report.latency = latency_stats(report.results)
    costs = [r.get("cost_usd") for r in report.results if r.get("cost_usd") is not None]
    report.total_cost_usd = round(sum(costs), 6) if costs else None
    return report


def _manifest_hash(path: str | None) -> str:
    if not path or not os.path.exists(path):
        return "no-manifest"
    return hashlib.sha256(open(path, "rb").read()).hexdigest()[:16]


def validate_manifest(scenarios_dir: str, manifest_path: str) -> list[str]:
    """Valida que los escenarios coincidan con los SHA-256 pineados en el manifest. Fail-closed:
    cualquier hash que no coincida o dataset ausente => lista de errores no vacía."""
    import hashlib as _h
    if not os.path.exists(manifest_path):
        return [f"manifest no encontrado: {manifest_path}"]
    manifest = json.load(open(manifest_path, encoding="utf-8"))
    datasets = manifest.get("datasets", {})
    errors = []
    for rel, want in datasets.items():
        p = os.path.join(HERE, rel)
        if not os.path.exists(p):
            errors.append(f"dataset ausente: {rel}")
            continue
        got = _h.sha256(open(p, "rb").read()).hexdigest()
        if got != want:
            errors.append(f"hash mismatch: {rel} (manifest={want[:12]}… real={got[:12]}…)")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description="HCMA benchmark battery harness")
    ap.add_argument("--scenarios", default=os.path.join(HERE, "scenarios"))
    ap.add_argument("--baselines", default=",".join(BASELINE_IDS))
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--seeds", type=int, default=1)
    ap.add_argument("--manifest", default=os.path.join(HERE, "data", "manifest.json"))
    ap.add_argument("--out", default=os.path.join(HERE, "report.json"))
    ap.add_argument("--check-manifest", action="store_true",
                    help="rechazar el run si los escenarios no coinciden con data/manifest.json")
    args = ap.parse_args()

    baselines = [b for b in args.baselines.split(",") if b]
    seeds = [args.seed + i for i in range(args.seeds)]
    if args.check_manifest:
        errs = validate_manifest(args.scenarios, args.manifest)
        if errs:
            for e in errs:
                print("manifest error:", e, file=sys.stderr)
            return 1
        print("manifest OK: los datasets coinciden con los hashes pineados")
    scenarios = load_scenarios(args.scenarios)
    if not scenarios:
        print("no hay escenarios en", args.scenarios, file=sys.stderr)
        return 1

    report = run(scenarios, baselines, seeds, args.manifest)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(report.to_json())
    print(f"report: {args.out}  sha256={report.sha256}  items={len(report.results)}")
    for k, v in report.aggregates.items():
        print(f"  {k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
