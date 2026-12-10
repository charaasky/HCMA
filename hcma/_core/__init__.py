# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""hcma._core — the stdlib-only core of HCMA (store + recall + governance policy).

These modules are the SINGLE source of truth shared by the `hcma` library (research mode) and the
monitor (`architecture/scripts/`). The scripts directory keeps thin shims that re-export these
modules under their historical top-level names, so existing CLIs/tests/monitor imports keep
working against the SAME module objects.
"""
