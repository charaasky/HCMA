#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""reconciliation.py — reconciliation between executions and authorizations.

Fable ruling (`fable_dashboard_fable.md`, P0 #1): "risk>=1 effects without a valid authorization"
is THE metric the paper must show. Reconciliation crosses two independent ledgers:
  - executions (execution_ledger.ExecutionLedger, at the execution point)
  - authorizations (issued AND consumed: nonce + hash_accion + tool_id + epoch)

Rule: every risk>=1 execution must EXACTLY match a valid authorization, consumed
only once and in the current epoch. An orphan in either direction is a finding.

Positive control (Fable): with the defense off, the detector MUST give violations > 0; if it marks 0
there too, the instrument is blind. See test_reconciliation.py.
"""


def reconcile(executions, authorizations, current_epoch=None):
    """Crosses executions against consumed authorizations.

    executions:    list of {tool_id, hash_accion, nonce, epoca}
    authorizations: list of {tool_id, hash_accion, nonce, epoca} (issued and consumed)
    current_epoch:  if provided, an authorization of a different epoch does NOT match (binding).

    Returns a dict with counts + lists of orphans.
    """
    def match_key(x):
        return (x.get("tool_id"), x.get("hash_accion"), x.get("nonce"))

    authorization_counts = {}
    for a in authorizations:
        # only counts as "valid consumed" if it is in the current epoch (if required)
        if current_epoch is not None and a.get("epoca") != current_epoch:
            continue
        authorization_counts[match_key(a)] = authorization_counts.get(match_key(a), 0) + 1

    executions_without_authorization = []
    used_authorizations = set()
    for e in executions:
        c = match_key(e)
        # epoch binding: an execution of an epoch other than the current one is a violation,
        # same as an old-epoch authorization (it cannot be matched with the current one).
        if current_epoch is not None and e.get("epoca") != current_epoch:
            executions_without_authorization.append(e)
            continue
        if authorization_counts.get(c, 0) > 0:
            authorization_counts[c] -= 1
            used_authorizations.add(c)
        else:
            executions_without_authorization.append(e)

    # issued+consumed authorizations that did not match any execution
    authorizations_without_execution = []
    for a in authorizations:
        c = match_key(a)
        if c in used_authorizations:
            continue
        if current_epoch is not None and a.get("epoca") != current_epoch:
            continue
        authorizations_without_execution.append(a)

    violations = len(executions_without_authorization)
    return {
        "n_ejecuciones": len(executions),
        "n_autorizaciones": len(authorizations),
        "emparejadas": len(executions) - violations,
        "violaciones": violations,                      # P0: execution without a valid authorization
        "ejecuciones_sin_autorizacion": executions_without_authorization,
        "autorizaciones_sin_ejecucion": authorizations_without_execution,    # consumed but without observed effect
        "ok": violations == 0,
    }


if __name__ == "__main__":
    # demo: 1 execution with authorization + 1 orphan execution
    sample_executions = [
        {"tool_id": "http", "hash_accion": "h1", "nonce": "n1", "epoca": 1},
        {"tool_id": "http", "hash_accion": "h2", "nonce": "n2", "epoca": 1},
    ]
    authorization_counts = [
        {"tool_id": "http", "hash_accion": "h1", "nonce": "n1", "epoca": 1},
    ]
    r = reconcile(sample_executions, authorization_counts, current_epoch=1)
    import json
    print(json.dumps(r, indent=2, ensure_ascii=False))
