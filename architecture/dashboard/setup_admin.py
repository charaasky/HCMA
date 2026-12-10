#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""setup_admin.py — initial admin credential for the dashboard, for the installer.

Rules (safe for reinstallation):
  - If the admin does not exist: creates it and returns "<username> <password>" (shown ONCE).
  - If it exists with `must_change_password=1` (never changed the initial one): rotates the
    password and returns the new one.
  - If it exists with `must_change_password=0` (already changed it): does NOT rotate it; returns
    "<username> __YA_CONFIGURADA__" so as not to overwrite a password the human already chose.
  - With `--force`: unconditionally regenerates the password and returns it (recovery path for
    a forgotten changed password; leaves the account in first-login state again).

Runs as the dashboard user (the `User=` in hcma-dashboard.service) to avoid breaking auth.db
ownership.

Usage:  sudo -u <dashboard-user> python3 setup_admin.py [--force]
"""
import sys

import auth


def main():
    force = "--force" in sys.argv[1:]
    auth.init()  # creates the schema + admin if it does not exist
    u = auth.user("admin")
    if force or u is None or u.get("must_change_password"):
        username, password = auth.reset_admin_password()
        print(f"{username} {password}")
        return
    print("admin __YA_CONFIGURADA__")


if __name__ == "__main__":
    main()
