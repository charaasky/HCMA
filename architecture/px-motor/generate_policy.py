#!/usr/bin/env python3
"""Generate the unsigned px-motor policy (signed later with `policygen -sign`).

Environment variables match deploy.sh:
  PXMOTOR_CGROUP          subject systemd cgroup (default: system.slice/hcma-firecracker.service)
  PXMOTOR_UID             subject UID (default: actual hcma-firecracker UID; fail-closed if absent)
  PXMOTOR_EXE             subject binary (default: firecracker)
  PXMOTOR_ALLOW           allowed auxiliary binaries, comma-separated (default: python3)
  PXMOTOR_MODE            alert | kill (default: kill, stop the subject on ESCAPE_*)
  PXMOTOR_OUTPUT          alert JSONL path (default: /var/lib/px-motor/alerts.jsonl)
  PXMOTOR_STATE           anti-rollback state file (default: /var/lib/px-motor/policy.serial)
  PXMOTOR_PIN_FINGERPRINT 1 binds the policy to this machine (default: 1)
  PXMOTOR_VALID_DAYS      validity period for not_after (default: 365)
  PXMOTOR_BIN             px-motor binary for -fingerprint (default: /usr/local/bin/px-motor)

The serial is MONOTONIC: read the anti-rollback state and propose +1. policygen signs it.
"""
import json
import os
import subprocess
import sys
import time


def _serial_actual(state_path: str) -> int:
    try:
        with open(state_path, encoding="utf-8") as f:
            return int(f.read().strip())
    except Exception:
        return 0


def _uid_firecracker() -> int:
    """Resolve the actual hcma-firecracker UID. Raises KeyError if the user is absent (fail-closed:
    the subject UID must be pinned explicitly when hcma-firecracker does not exist — never assume 995)."""
    import pwd
    return pwd.getpwnam("hcma-firecracker").pw_uid


def _fingerprint(binary: str) -> str:
    try:
        out = subprocess.run(
            [binary, "-fingerprint"], capture_output=True, text=True, timeout=15
        )
        return out.stdout.strip()
    except Exception:
        return ""


def main() -> int:
    cgroup = os.environ.get("PXMOTOR_CGROUP", "system.slice/hcma-firecracker.service")
    uid_env = os.environ.get("PXMOTOR_UID")
    if uid_env:
        uid = int(uid_env)
    else:
        try:
            uid = _uid_firecracker()
        except KeyError:
            print(
                "PXMOTOR_UID unset and user 'hcma-firecracker' not found; "
                "set PXMOTOR_UID explicitly (fail-closed).",
                file=sys.stderr,
            )
            return 2
    exe = os.environ.get("PXMOTOR_EXE", "firecracker")
    allow = [a.strip() for a in os.environ.get("PXMOTOR_ALLOW", "python3").split(",") if a.strip()]
    mode = os.environ.get("PXMOTOR_MODE", "kill")
    output = os.environ.get("PXMOTOR_OUTPUT", "/var/lib/px-motor/alerts.jsonl")
    state = os.environ.get("PXMOTOR_STATE", "/var/lib/px-motor/policy.serial")
    pin = os.environ.get("PXMOTOR_PIN_FINGERPRINT", "1") == "1"
    days = int(os.environ.get("PXMOTOR_VALID_DAYS", "365"))
    binary = os.environ.get("PXMOTOR_BIN", "/usr/local/bin/px-motor")

    if mode not in ("alert", "kill"):
        print(f"Invalid PXMOTOR_MODE: {mode} (expected alert|kill)", file=sys.stderr)
        return 2

    serial = _serial_actual(state) + 1
    not_after = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + days * 86400))
    fingerprint = _fingerprint(binary) if pin else ""

    policy = {
        "serial": serial,
        "not_after": not_after,
        "fingerprint": fingerprint,
        "subject": {"cgroup": cgroup, "uid": uid, "exe": exe, "allow": allow},
        "rules": {"mode": mode, "active": []},
        "sinks": {"output": output},
    }
    json.dump(policy, sys.stdout, indent=2, ensure_ascii=False)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
