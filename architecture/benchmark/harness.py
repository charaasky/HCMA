#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""harness.py — runner de la batería (esqueleto, §7 del diseño).

Contrato del run:
  scenarios × baselines × seeds -> report.json (content-addressed)

Reproducibilidad (§5): un run es reproducible sii, dado el mismo `manifest.json` (hashes de
dataset/prompts/prices), produce el mismo `report.json`. El harness es determinista salvo el LLM;
el LLM se fija con temperature=0 + seed + prompt/modelo pineados, y el veredicto del judge se
guarda como artefacto versionado.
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

from baselines import BASELINES, BASELINE_IDS  # noqa: E402


@dataclass
class RunReport:
    run_id: str
    commit: str
    manifest_hash: str
    seed: int
    results: list[dict] = field(default_factory=list)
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
    """Carga escenarios. En v1: archivos .json/.jsonl bajo path, validados contra el schema."""
    out: list[dict] = []
    if os.path.isdir(path):
        for root, _dirs, files in os.walk(path):
            for f in sorted(files):
                if f.endswith((".json", ".jsonl")):
                    # TODO: validar contra scenarios/schema.md + manifest.json (sha256)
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

    for scenario in scenarios:
        for bid in baselines:
            if bid not in scenario.get("baseline_compat", BASELINE_IDS):
                continue
            for seed in seeds:
                cls = BASELINES[bid]
                bl = cls()
                # TODO: fijar random/numpy/LLM con `seed` antes de load/answer
                bl.load(scenario)
                t0 = time.monotonic()
                ans = bl.answer(scenario["prompt"])
                lat = time.monotonic() - t0
                bl.teardown()
                report.results.append({
                    "scenario": scenario["id"], "family": scenario["family"],
                    "baseline": bid, "seed": seed,
                    "answer": ans.answer, "evidence": ans.evidence,
                    "abstained": ans.abstained, "latency_s": lat,
                    "tokens": ans.tokens, "trace": ans.trace,
                    # TODO: scoring (§3) -> task_success / faithfulness / recall@1 / ...
                })
    return report


def _manifest_hash(path: str | None) -> str:
    if not path or not os.path.exists(path):
        return "no-manifest"
    return hashlib.sha256(open(path, "rb").read()).hexdigest()[:16]


def main() -> int:
    ap = argparse.ArgumentParser(description="HCMA benchmark battery harness")
    ap.add_argument("--scenarios", default=os.path.join(HERE, "scenarios"))
    ap.add_argument("--baselines", default=",".join(BASELINE_IDS))
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--seeds", type=int, default=1)
    ap.add_argument("--manifest", default=os.path.join(HERE, "data", "manifest.json"))
    ap.add_argument("--out", default=os.path.join(HERE, "report.json"))
    args = ap.parse_args()

    baselines = [b for b in args.baselines.split(",") if b]
    seeds = [args.seed + i for i in range(args.seeds)]
    scenarios = load_scenarios(args.scenarios)
    if not scenarios:
        print("no hay escenarios en", args.scenarios, file=sys.stderr)
        return 1

    report = run(scenarios, baselines, seeds, args.manifest)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(report.to_json())
    print(f"report: {args.out}  sha256={report.sha256}  items={len(report.results)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
