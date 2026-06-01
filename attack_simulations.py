#!/usr/bin/env python3
"""
attack_simulations.py
Attack simulations for NitroWatch detection validation.

IMPORTANT: Run Nitro for at least 3 minutes before running any
attack to allow R02 startup grace period to expire.

Usage:
    python3 attack_simulations.py <attack_type>

Attack types:
    r01       — mass file deletion
    r02       — credential access
    r03       — sensitive file enumeration (replaces execve burst)
    r04       — mass chmod
    r05       — ptrace
    killchain — r02 + r01 combined
    all       — run all with delays
"""

import os
import sys
import time
import pathlib
import subprocess

def r01_mass_deletion():
    """
    R01 — Mass File Deletion (MITRE T1070)
    Deletes 50 files rapidly via os.unlink().
    All calls land in one Nitro batch = clear per-batch spike.
    """
    print("[R01] Mass file deletion starting...")
    base = pathlib.Path('/home/nitro/attack_test')
    base.mkdir(exist_ok=True)

    for i in range(50):
        (base / f'evidence_{i}.log').write_text('data')

    for i in range(50):
        os.unlink(base / f'evidence_{i}.log')

    print("[R01] Done — 50 files deleted")


def r02_credential_access():
    """
    R02 — Credential File Access (MITRE T1003)
    Directly opens /etc/shadow and /etc/sudoers.
    Must run >2 min after Nitro starts (grace period).
    """
    print("[R02] Credential access starting...")

    for path in ['/etc/shadow', '/etc/sudoers', '/etc/sudoers.d']:
        try:
            with open(path, 'r') as f:
                _ = f.read(100)
            print(f"[R02] Read {path}")
        except (PermissionError, IsADirectoryError):
            print(f"[R02] {path} access denied (openat still logged)")

    print("[R02] Done")


def r03_sensitive_enumeration():
    """
    R03 — Sensitive File Enumeration (MITRE T1083)
    Rapidly opens many files across /etc/ — reconnaissance pattern.
    Single process, sequential opens = concentrated in one/few batches.
    This replaces execve burst which couldn't be reliably simulated
    on a multi-CPU VM.

    Detection: >15 openat calls on /etc/ paths in one batch
    (excluding the specific sensitive paths already covered by R02)
    """
    print("[R03] Sensitive file enumeration starting...")

    # Files an attacker would enumerate during reconnaissance
    targets = [
        '/etc/hosts',
        '/etc/hostname',
        '/etc/passwd',
        '/etc/group',
        '/etc/os-release',
        '/etc/issue',
        '/etc/crontab',
        '/etc/environment',
        '/etc/profile',
        '/etc/bash.bashrc',
        '/etc/ssh/sshd_config',
        '/etc/fstab',
        '/etc/mtab',
        '/etc/resolv.conf',
        '/etc/nsswitch.conf',
        '/etc/security/limits.conf',
        '/etc/pam.d/common-auth',
        '/etc/login.defs',
        '/etc/sysctl.conf',
        '/etc/modules',
    ]

    opened = 0
    for path in targets:
        try:
            with open(path, 'r') as f:
                _ = f.read(50)
            opened += 1
        except (PermissionError, FileNotFoundError):
            opened += 1  # openat attempt still logged even if denied

    print(f"[R03] Done — {opened} sensitive files accessed")


def r04_mass_chmod():
    """
    R04 — Mass Permission Change (MITRE T1222)
    Changes permissions on 15 files in one batch.
    """
    print("[R04] Mass chmod starting...")
    base = pathlib.Path('/home/nitro/attack_test')
    base.mkdir(exist_ok=True)

    files = []
    for i in range(15):
        f = base / f'chmod_target_{i}'
        f.write_text('data')
        files.append(f)

    for f in files:
        os.chmod(f, 0o777)

    for f in files:
        f.unlink()

    print("[R04] Done — 15 files chmod'd")


def r05_ptrace():
    """
    R05 — Ptrace Detected (MITRE T1055)
    Uses strace to trigger ptrace syscall.
    """
    print("[R05] Ptrace starting...")
    subprocess.run(
        ['strace', '-e', 'trace=read', '-c', 'ls', '/tmp'],
        capture_output=True,
        timeout=10
    )
    print("[R05] Done")


def killchain():
    """
    Kill-chain: Reconnaissance → Credential dump → Evidence removal.
    Simulates realistic attacker sequence:
    1. Enumerate sensitive files (T1083)
    2. Dump credentials (T1003)
    3. Delete evidence (T1070)
    """
    print("[KILL-CHAIN] Starting...")
    r03_sensitive_enumeration()
    print("[KILL-CHAIN] Waiting 10s...")
    time.sleep(10)
    r02_credential_access()
    print("[KILL-CHAIN] Waiting 10s...")
    time.sleep(10)
    r01_mass_deletion()
    print("[KILL-CHAIN] Complete")


def run_all():
    """Run all attacks with cooldown delays between them."""
    print("Running all attacks.")
    print("Ensure Nitro has been running for 3+ minutes.\n")

    attacks = [
        ("R01 Mass Deletion",           r01_mass_deletion),
        ("R02 Credential Access",        r02_credential_access),
        ("R03 Sensitive Enumeration",    r03_sensitive_enumeration),
        ("R04 Mass Chmod",               r04_mass_chmod),
        ("R05 Ptrace",                   r05_ptrace),
    ]

    for name, func in attacks:
        print(f"\n{'='*50}")
        print(f"Running: {name}")
        print('='*50)
        func()
        print("Waiting 35s (cooldown)...")
        time.sleep(35)

    print("\nAll attacks complete.")


# ── Main ──────────────────────────────────────────────────────
if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    ATTACKS = {
        'r01':       r01_mass_deletion,
        'r02':       r02_credential_access,
        'r03':       r03_sensitive_enumeration,
        'r04':       r04_mass_chmod,
        'r05':       r05_ptrace,
        'killchain': killchain,
        'all':       run_all,
    }

    attack = sys.argv[1].lower()
    if attack not in ATTACKS:
        print(f"Unknown: {attack}. Valid: {', '.join(ATTACKS.keys())}")
        sys.exit(1)

    ATTACKS[attack]()
