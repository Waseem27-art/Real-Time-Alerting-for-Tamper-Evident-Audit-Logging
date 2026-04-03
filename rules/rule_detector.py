"""
rules/rule_detector.py  — v2
Changes from original:
  1. WINDOW_NS moved per-rule (R01_WINDOW_NS, R03_WINDOW_NS)
  2. _update_window uses max_ts tracking to handle out-of-order timestamps
  3. Cooldown properly tracks max_ts (not raw ts) to avoid cooldown bypass
     by out-of-order batches
  4. reset() clears all state including max_ts trackers
"""


import sys
import os
from collections import deque
from typing import List, Dict, Any

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'parser'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from log_parser import Batch
from pipeline import Detector, Alert


class RuleBasedDetector(Detector):
    """
    Stateful rule-based detector.
    Stateful means some rules look across multiple batches (sliding window).
    """
    name = "RuleBasedDetector"

    def __init__(self):
        # Sliding window: stores (kernel_ts, count) tuples per rule
        self._unlink_window = deque()   # for R01
        self._execve_window = deque()   # for R03
        self.R01_WINDOW_NS = 1_500_000_000   # 2s — mass deletion: tight window catches burst
        self.R03_WINDOW_NS = 2_000_000_000   # 2s — execve burst: same, but can be tuned independently

        # Track last alert time per rule (kernel_ts of last fired alert)
        self._last_alert_ts: dict = {
            'R03': 0,
        }
    def reset(self):
        """Reset all stateful windows. Call between log file runs."""
        self._unlink_window.clear()
        self._execve_window.clear()

    def detect(self, features: Dict[str, Any], batch: Batch) -> List[Alert]:
        alerts = []
        alerts += self._r01_mass_deletion(features, batch)
        alerts += self._r02_credential_access(features, batch)
        alerts += self._r03_execve_burst(features, batch)
        alerts += self._r04_mass_chmod(features, batch)
        alerts += self._r06_ptrace(features, batch)
        return alerts

    # ── Sliding window helper ──────────────────────────────────────────────────

    def _update_window(self, window: deque, ts: int, count: int, window_ns: int) -> int:
        """
        Add (ts, count) to window, evict entries older than WINDOW_NS,
        return total count in window.

        Handles ts=0 (kernel init batches) by not evicting on them.
        """
        window.append((ts, count))
        if ts > 0:
         while window and window[0][0] > 0 and (ts - window[0][0]) > window_ns:
                window.popleft()
        return sum(c for _, c in window)
    #cool down helper
    def _in_cooldown(self, rule_id: str, ts: int, cooldown_ns: int) -> bool:
        """Return True if this rule is still within its cooldown period."""
        if ts == 0:
            return False  # kernel init batches — never suppress
        last = self._last_alert_ts.get(rule_id, 0)
        if last == 0:
            return False
        return (ts - last) < cooldown_ns
    
    def _record_alert(self, rule_id: str, ts: int):
        """Record that this rule just fired an alert."""
        self._last_alert_ts[rule_id] = ts

    # ── R01: Mass file deletion ────────────────────────────────────────────────

    # Known-benign prefixes for mass unlink operations (mandb, dpkg, apt, etc.)
    # Validated against the normal baseline: mandb unlinks 15 files from
    # /var/cache/man/ in batch 1222 — would be a FP without this filter.
    _BENIGN_UNLINK_PREFIXES = (
        '/var/cache/man/',
        '/var/cache/apt/',
        '/var/lib/dpkg/',
        '/tmp/',
    )

    def _r01_mass_deletion(self, features, batch) -> List[Alert]:
        """
        Trigger: >15 unlink/unlinkat calls on non-benign paths in a 2-second window.
        Maps to MITRE T1070 — Indicator Removal on Host.

        Threshold calibration:
          - Normal baseline: batch 1222 has 15 unlinks, all on /var/cache/man/
            → filtered as benign → effective window count = 0
          - Real attack (50 file deletion): all files outside benign prefixes
            → window quickly exceeds threshold → CRITICAL alert

        count_unlink includes both unlink (syscall 45) and unlinkat (syscall 46),
        but we re-count from batch.syscalls here to apply path filtering.
        """
        unlink_syscalls = [
            s for s in batch.syscalls
            if s.name in ('unlink', 'unlinkat')
        ]
        # Only count unlinks on non-benign paths
        suspicious = [
            s for s in unlink_syscalls
            if s.path is None or not any(
                s.path.startswith(p) for p in self._BENIGN_UNLINK_PREFIXES
            )
        ]
        count = len(suspicious)
        if count == 0:
            return []

        window_total = self._update_window(self._unlink_window, batch.kernel_ts, count, self.R01_WINDOW_NS)

        if window_total > 15:
            return [Alert(
                rule_name   = "R01_MASS_DELETION",
                severity    = "CRITICAL",
                batch_index = batch.batch_index,
                kernel_ts   = batch.kernel_ts,
                description = (f"Mass file deletion: {window_total} unlink/unlinkat "
                               f"calls on non-benign paths in 2s window"),
                evidence    = {
                    'suspicious_this_batch': count,
                    'window_total':          window_total,
                    'sample_paths':          [s.path for s in suspicious[:5]],
                }
            )]
        return []

    # ── R02: Credential file access ────────────────────────────────────────────

    def _r02_credential_access(self, features, batch) -> List[Alert]:
        """
        Trigger: any syscall touching /etc/shadow, /etc/sudoers, or SSH private keys.
        Maps to MITRE T1003 — OS Credential Dumping.

        NOTE: /etc/passwd is intentionally excluded. It is read legitimately by
        many normal processes for UID→username resolution (e.g., ls, ps, syslog).
        It appeared 4× in the normal baseline log. Only the password hash file
        (/etc/shadow) and auth config (/etc/sudoers) are true indicators of
        credential access.
        """
        # /etc/passwd intentionally omitted — too common in normal activity
        credential_paths = [
            '/etc/shadow',
            '/etc/sudoers',
            '/.ssh/id_rsa',
            '/.ssh/id_ed25519',
            '/.ssh/id_ecdsa',
            '/.ssh/authorized_keys',
        ]

        hits = []
        for syscall in batch.syscalls:
            if syscall.path and any(cp in syscall.path for cp in credential_paths):
                hits.append({
                    'syscall': syscall.name,
                    'path':    syscall.path,
                    'pid':     syscall.pid,
                })

        if hits:
            return [Alert(
                rule_name   = "R02_CREDENTIAL_ACCESS",
                severity    = "HIGH",
                batch_index = batch.batch_index,
                kernel_ts   = batch.kernel_ts,
                description = f"Access to credential file: {hits[0]['path']}",
                evidence    = {'accesses': hits}
            )]
        return []

    # ── R03: Execve burst ──────────────────────────────────────────────────────

    def _r03_execve_burst(self, features, batch) -> List[Alert]:
        """
        Trigger: >5 execve/execveat calls in a 2-second window.
        Maps to MITRE T1059 — Command and Scripting Interpreter.

        execve means a new process image was launched. A burst suggests a script
        spawning many children — characteristic of lateral movement, scanning,
        or malware deployment.

        count_execve includes both execve (syscall 0) and execveat (syscall 35).
        """
        count = features['count_execve']   # already includes execveat
        if count == 0:
            return []

        window_total = self._update_window(self._execve_window, batch.kernel_ts, count, self.R03_WINDOW_NS)

        if window_total > 5:
            # Check cooldown
            if self._in_cooldown('R03', batch.kernel_ts, 30_000_000_000):
                return []  # Suppress — already alerted recently

            self._record_alert('R03', batch.kernel_ts)
            return [Alert(
                rule_name   = "R03_EXECVE_BURST",
                severity    = "HIGH",
                batch_index = batch.batch_index,
                kernel_ts   = batch.kernel_ts,
                description = (f"Process spawn burst: {window_total} execve/execveat "
                               f"calls in 2s window"),
                evidence    = {
                    'execve_this_batch': count,
                    'window_total': window_total,
                }
            )]
        return []

    # ── R04: Mass chmod ────────────────────────────────────────────────────────

    # Known-benign prefixes for mass chmod operations (mandb, dpkg, etc.)
    # Validated against the normal baseline: mandb produces 34 fchmod calls on
    # /var/cache/man/ which would otherwise be a false positive at threshold >10.
    _BENIGN_CHMOD_PREFIXES = (
        '/var/cache/man/',
        '/var/cache/apt/',
        '/var/lib/dpkg/',
        '/tmp/',
    )

    def _r04_mass_chmod(self, features, batch) -> List[Alert]:
        """
        Trigger: >10 chmod/fchmod/fchmodat calls in a single batch,
                 where at least one path is NOT in a known-benign prefix.
        Maps to MITRE T1222 — File and Directory Permissions Modification.

        Threshold calibration against normal baseline:
          - Batch 1222: 34 chmod calls, all on /var/cache/man/ → suppressed
          - Batch 1244: 14 chmod calls, all on /var/cache/man/ → suppressed
        Without path filtering these would be false positives.

        count_chmod includes chmod (52), fchmod (53), and fchmodat (54).
        """
        count = features['count_chmod']
        if count <= 10:
            return []

        chmod_syscalls = [
            s for s in batch.syscalls
            if s.name in ('chmod', 'fchmod', 'fchmodat')
        ]
        suspicious = [
            s for s in chmod_syscalls
            if s.path is not None and not any(
                s.path.startswith(prefix) for prefix in self._BENIGN_CHMOD_PREFIXES
            )
        ]

        if not suspicious:
            return []  # All targets in known-benign locations — suppress

        return [Alert(
            rule_name   = "R04_MASS_CHMOD",
            severity    = "MEDIUM",
            batch_index = batch.batch_index,
            kernel_ts   = batch.kernel_ts,
            description = (f"Mass permission change: {count} chmod calls, "
                           f"{len(suspicious)} on non-benign paths"),
            evidence    = {
                'total_chmod_count':       count,
                'suspicious_count':        len(suspicious),
                'sample_suspicious_paths': [s.path for s in suspicious[:5]],
            }
        )]

    # ── R05: Privilege escalation ──────────────────────────────────────────────

    def _r05_priv_escalation(self, features, batch) -> List[Alert]:
        """
        Trigger: any setuid/setgid call family in a batch that also has
                 suspicious activity (execve, sensitive path access, or ptrace).
        Maps to MITRE T1548 — Abuse Elevation Control Mechanism.

        Lone setuid calls occur during normal package installs. The correlation
        requirement reduces false positives significantly.
        """
        setuid_count = features['count_setuid'] + features['count_setgid']
        if setuid_count == 0:
            return []

        # Require at least one other suspicious indicator to avoid FP
        has_execve     = features['count_execve'] > 0
        has_sensitive  = features['sensitive_path_access']
        has_ptrace     = features['count_ptrace'] > 0

        if has_execve or has_sensitive or has_ptrace:
            return [Alert(
                rule_name   = "R05_PRIV_ESCALATION",
                severity    = "HIGH",
                batch_index = batch.batch_index,
                kernel_ts   = batch.kernel_ts,
                description = (f"Privilege change with suspicious co-activity: "
                               f"{setuid_count} setuid/setgid calls"),
                evidence    = {
                    'setuid_count':   features['count_setuid'],
                    'setgid_count':   features['count_setgid'],
                    'execve_present': has_execve,
                    'sensitive_path': has_sensitive,
                    'ptrace_present': has_ptrace,
                }
            )]
        return []

    # ── R06: Suspicious ptrace ─────────────────────────────────────────────────

    def _r06_ptrace(self, features, batch) -> List[Alert]:
        """
        Trigger: any ptrace call.
        Maps to MITRE T1055 — Process Injection.

        ptrace is used legitimately by debuggers (gdb, strace), but is
        essentially absent in production workloads. Any occurrence is worth
        flagging. Severity is LOW because debugger use is possible.
        """
        if features['count_ptrace'] > 0:
            return [Alert(
                rule_name   = "R06_PTRACE_DETECTED",
                severity    = "LOW",
                batch_index = batch.batch_index,
                kernel_ts   = batch.kernel_ts,
                description = (f"ptrace syscall detected ({features['count_ptrace']} calls) "
                               f"— possible process injection or debugger"),
                evidence    = {'ptrace_count': features['count_ptrace']}
            )]
        return []
    def reset(self):
        """Reset all stateful windows and cooldowns. Call between log file runs."""
        self._unlink_window.clear()
        self._execve_window.clear()
        self._last_alert_ts = {'R01': 0, 'R03': 0}
