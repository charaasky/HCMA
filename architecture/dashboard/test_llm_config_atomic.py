#!/usr/bin/env python3
# test_llm_config_atomic.py — B6: llm_config no pierde ni rota secretos en silencio.
#
# - _master_key(): creación atómica first-wins (N hilos sobre un dir vacío obtienen LA MISMA key).
# - _read_raw(): un config que existe pero no parsea => RuntimeError (nunca {} silencioso).
# - save(): sobre un config corrupto aborta y NO pisa el archivo (no pierde las keys).
import os
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
for p in (HERE, os.path.join(HERE, "..", "scripts"), os.path.join(HERE, "..", "..", ".deps")):
    if os.path.isdir(p) and p not in sys.path:
        sys.path.insert(0, p)

import llm_config as LC  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def test_master_key_first_wins_concurrent():
    tmp = tempfile.mkdtemp()
    key_path = os.path.join(tmp, "subdir", "llm_config.key")
    orig = LC.KEY_PATH
    LC.KEY_PATH = key_path
    results = {}
    barrier = threading.Barrier(8)

    def worker(i):
        barrier.wait()
        try:
            results[i] = LC._master_key()
        except Exception as e:  # noqa: BLE001
            results[i] = e

    try:
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        LC.KEY_PATH = orig

    keys = [v for v in results.values() if isinstance(v, bytes)]
    check("8 hilos => misma key", len(keys) == 8 and len(set(keys)) == 1, results)
    check("key de 32 bytes", bool(keys) and len(keys[0]) == 32)
    leftover = [f for f in os.listdir(os.path.dirname(key_path)) if ".tmp." in f]
    check("sin tmp residual", leftover == [])


def test_read_raw_fail_loud_on_corrupt():
    tmp = tempfile.mkdtemp()
    cfg = os.path.join(tmp, "llm_config.json")
    with open(cfg, "w") as f:
        f.write("{ esto no es json valido ")
    orig = LC.CONFIG_PATH
    LC.CONFIG_PATH = cfg
    try:
        try:
            LC._read_raw()
            check("config corrupta => raise", False)
        except RuntimeError:
            check("config corrupta => raise", True)
    finally:
        LC.CONFIG_PATH = orig


def test_save_does_not_overwrite_corrupt():
    tmp = tempfile.mkdtemp()
    cfg = os.path.join(tmp, "llm_config.json")
    key_path = os.path.join(tmp, "k", "llm_config.key")
    with open(cfg, "w") as f:
        f.write("{ corrupt ")
    orig_cfg = LC.CONFIG_PATH
    orig_key = LC.KEY_PATH
    LC.CONFIG_PATH = cfg
    LC.KEY_PATH = key_path
    try:
        try:
            LC.save({"provider": "openai"})
            check("save sobre corrupta => raise", False)
        except RuntimeError:
            check("save sobre corrupta => raise", True)
        content = open(cfg).read()
        check("el archivo corrupto se preserva", "corrupt" in content)
    finally:
        LC.CONFIG_PATH = orig_cfg
        LC.KEY_PATH = orig_key


if __name__ == "__main__":
    test_master_key_first_wins_concurrent()
    test_read_raw_fail_loud_on_corrupt()
    test_save_does_not_overwrite_corrupt()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
