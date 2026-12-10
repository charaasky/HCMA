# pytest configuration for tests/.
#
# Several files in this directory are SCRIPT-style tests (module-level asserts + an unguarded
# `sys.exit()`), not pytest tests. They are executed by `.gitlab-ci/run_python_tests.sh` as
# standalone scripts (`python3 test_x.py`). If pytest imports them during collection, their
# `sys.exit()` raises SystemExit and aborts the whole run with an INTERNALERROR. Excluding them
# here lets `pytest tests/` collect and run the real pytest/unittest tests cleanly.
collect_ignore = [
    "test_denylist_intent.py",
    "test_intent_governance.py",
    "test_intent_memoization.py",
    "test_writeback_clarification.py",
]
