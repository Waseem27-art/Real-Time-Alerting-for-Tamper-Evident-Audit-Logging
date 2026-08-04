"""
feature_extractor.py
Converts a list of Batch objects into a feature dict per batch.
These features are what every detector (rule-based or ML) will consume.

Syscall-variant aggregation (names per Nitro's Decoder.py sys_map; this module
matches on NAMES, not numbers):
  - count_unlink  aggregates unlink + unlinkat
  - count_execve  aggregates execve + execveat
  - count_chmod   aggregates chmod + fchmod + fchmodat
  - count_clone   aggregates clone + clone3
  - count_kill    aggregates kill + tgkill
  - count_setuid  aggregates setuid + setresuid + setreuid + setfsuid
  - count_setgid  aggregates setgid + setresgid + setregid + setfsgid
  - count_rename  aggregates rename + renameat + renameat2 — see NOTE
NOTE: Nitro does not hook the rename family, so count_rename is constant-zero
in this deployment. It is retained deliberately (see the inline comment on the
count_rename feature) as an additional feature that will become active if
Nitro's syscall coverage is extended.
"""

import sys
import os
from collections import Counter
from typing import List, Dict, Any

sys.path.insert(0, os.path.dirname(__file__))
from log_parser import Batch


# Sensitive paths that should almost never appear in normal activity
# NOTE: /etc/passwd intentionally omitted — UID→name resolution is common
# in normal processes (ls, ps, syslog, etc.) and appeared 4x in our dataset.
SENSITIVE_PATHS = [
    '/etc/shadow', '/etc/sudoers',
    '/root/', '/.ssh/', '/etc/cron',
]

LOG_PATHS = ['/var/log/', '/var/log']


def extract_features(batch: Batch) -> Dict[str, Any]:
    """
    Extract a feature dictionary from a single batch.
    Returns a flat dict suitable for rule evaluation or ML input.

    All syscall counts aggregate variants (e.g. unlink + unlinkat)
    so detectors don't need to know the internal syscall numbering.
    """
    syscall_names  = batch.syscall_names
    syscall_counts = Counter(syscall_names)
    paths          = list(batch.unique_paths)
    pids           = list(batch.unique_pids)

    features = {
        # ── Batch-level metadata ───────────────────────────────────────────
        'batch_index'      : batch.batch_index,
        'kernel_ts'        : batch.kernel_ts,
        'size'             : batch.size,
        'total_syscalls'   : len(syscall_names),
        'unique_pids'      : len(pids),
        'unique_paths'     : len(paths),
        'unique_fds'       : len(batch.unique_fds),

        # ── Syscall counts ─────────────────────────────────────────────────
        # FIX: count both unlink (45) and unlinkat (46)
        'count_unlink'     : (syscall_counts.get('unlink', 0) +
                              syscall_counts.get('unlinkat', 0)),

        # Aggregates both execve and execveat
        'count_execve'     : (syscall_counts.get('execve', 0) +
                              syscall_counts.get('execveat', 0)),

        # Aggregates chmod, fchmod, and fchmodat
        'count_chmod'      : (syscall_counts.get('chmod', 0) +
                              syscall_counts.get('fchmod', 0) +
                              syscall_counts.get('fchmodat', 0)),

        # FIX: count clone (32) and clone3 (73)
        'count_clone'      : (syscall_counts.get('clone', 0) +
                              syscall_counts.get('clone3', 0)),

        # These have only one variant each in Nitro's syscall set
        'count_read'       : syscall_counts.get('read', 0),
        'count_write'      : syscall_counts.get('write', 0),
        'count_openat'     : syscall_counts.get('openat', 0),
        'count_kill'       : (syscall_counts.get('kill', 0) +
                              syscall_counts.get('tgkill', 0)),
        'count_ptrace'     : syscall_counts.get('ptrace', 0),
        'count_mmap'       : syscall_counts.get('mmap', 0),
        'count_mprotect'   : syscall_counts.get('mprotect', 0),
        'count_connect'    : syscall_counts.get('connect', 0),
        'count_socket'     : syscall_counts.get('socket', 0),
        # count_rename aggregates rename/renameat/renameat2. Nitro does not
        # currently hook the rename family, so this is constant-zero in this
        # deployment. Retained as an additional feature that activates if Nitro's
        # syscall coverage is extended; contributes no discriminative signal now.
        'count_rename'     : (syscall_counts.get('rename', 0) +
                              syscall_counts.get('renameat', 0) +
                              syscall_counts.get('renameat2', 0)),
        'count_setuid'     : (syscall_counts.get('setuid', 0) +
                              syscall_counts.get('setresuid', 0) +
                              syscall_counts.get('setreuid', 0) +
                              syscall_counts.get('setfsuid', 0)),
        'count_setgid'     : (syscall_counts.get('setgid', 0) +
                              syscall_counts.get('setresgid', 0) +
                              syscall_counts.get('setregid', 0) +
                              syscall_counts.get('setfsgid', 0)),

        # ── Path-based features ────────────────────────────────────────────
        'sensitive_path_access' : any(
            any(s in (p or '') for s in SENSITIVE_PATHS) for p in paths
        ),
        'log_path_access'       : any(
            any(l in (p or '') for l in LOG_PATHS) for p in paths
        ),
        'all_paths'             : paths,   # keep raw for rule matching

        # ── Syscall diversity ──────────────────────────────────────────────
        'unique_syscall_types'  : len(set(syscall_names)),
        'syscall_names_set'     : set(syscall_names),
    }

    return features


def extract_all_features(batches: List[Batch]) -> List[Dict[str, Any]]:
    """Extract features from every batch in a parsed log."""
    return [extract_features(b) for b in batches]
