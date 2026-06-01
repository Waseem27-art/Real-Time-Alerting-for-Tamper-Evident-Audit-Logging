
from __future__ import annotations
from collections import deque
from typing import List
from pipeline import Detector, Alert


class RuleBasedDetector(Detector):
    name = "RuleBasedDetector"

    R01_WINDOW_NS   = 2_000_000_000  
    R03_BATCH_THRESHOLD  = 5  
    R01_COOLDOWN_NS = 30_000_000_000  
    R03_COOLDOWN_NS = 30_000_000_000  
    R02_STARTUP_GRACE_NS = 120_000_000_000  

    # ── paths treated as benign for R01 / R04 ─────────────────────────
    _BENIGN_PREFIXES = (
        '/var/cache/man/',
        '/var/cache/apt/',
        '/var/cache/fontconfig/',
        '/var/lib/dpkg/',
        '/tmp/',
        '/run/',
        '/home/nitro/.cache/',
        '/home/nitro/.local/share/keyrings/',
        '/home/nitro/.local/share/recently-used',
        '/home/nitro/snap/',          
        '/var/lib/ubuntu-advantage/',
        '/home/nitro/.mozilla/',
        '/var/lib/apt/',
        '/var/lib/snapd/',
    )

    # ── credential paths for R02 ──────────────────────────────────────
    _SENSITIVE_PATHS = (
        '/etc/shadow',
        '/etc/sudoers',
        '/root/',
        '/.ssh/',
        '/etc/cron',
    )
    # System processes that legitimately read /etc/shadow
    # (PAM, sssd, gdm, lightdm do periodic auth checks)
    _R02_EXCLUDED_COMMS = (
        'sssd',
        'gdm',
        'gdm3',
        'lightdm',
        'systemd',
    )
    # ── recon-interesting paths (not read by normal desktop apps) ──
    _R03_RECON_PATHS = (
        '/etc/crontab',
        '/etc/cron.',           # cron.d, cron.daily etc
        '/etc/ssh/',
        '/etc/environment',
        '/etc/profile',
        '/etc/bash',            # bash.bashrc, bash_completion
        '/etc/hosts.allow',
        '/etc/hosts.deny',
        '/etc/sysctl',
        '/etc/modules',
    )
    # ─────────────────────────────────────────────────────────────────
    def __init__(self, enabled_rules=None):
        """
        enabled_rules: iterable of rule IDs to enable, e.g. ['R01', 'R02'].
                       Default (None) enables all rules — backward compatible.
        """
        if enabled_rules is None:
            self._enabled_rules = {'R01', 'R02', 'R03', 'R04', 'R05'}
        else:
            self._enabled_rules = set(enabled_rules)
        self._r02_seen_pids: set = set()
        self._r02_first_ts: int = 0
        self._unlink_window: deque = deque()

        self._r01_max_ts: int = 0
        self._r03_seen_paths: set = set()
        self._last_alert_ts: dict = {
            'R01': 0,
            'R03': 0,
        }

    # ─────────────────────────────────────────────────────────────────
    # Core interface
    # ─────────────────────────────────────────────────────────────────

    def detect(self, features: dict, batch) -> List[Alert]:
        alerts: List[Alert] = []
        if 'R01' in self._enabled_rules:
            alerts.extend(self._r01_mass_deletion(features, batch))
        if 'R02' in self._enabled_rules:
            alerts.extend(self._r02_credential_access(features, batch))
        if 'R03' in self._enabled_rules:
            alerts.extend(self._r03_sensitive_enumeration(features, batch))
        if 'R04' in self._enabled_rules:
            alerts.extend(self._r04_mass_chmod(features, batch))
        if 'R05' in self._enabled_rules:
            alerts.extend(self._r05_ptrace(features, batch))
        return alerts

    def reset(self):
        """Reset ALL state. Call between independent log-file evaluations."""
        self._unlink_window.clear()
        self._r01_max_ts = 0
        self._last_alert_ts = {'R01': 0, 'R03': 0}
        self._r02_seen_pids = set()
        self._r02_first_ts = 0
        self._r03_seen_paths = set()
    # ─────────────────────────────────────────────────────────────────
    # Window helpers
    # ─────────────────────────────────────────────────────────────────

    def _update_window(
        self,
        window: deque,
        ts: int,
        count: int,
        window_ns: int,
        max_ts_attr: str,
    ) -> int:

        if ts == 0:
            # Zero-ts kernel-init batch — skip adding to window entirely.
            # Still return the current window total so the rule can still check.
            return sum(c for _, c in window)

        window.append((ts, count))

        # Update per-window max timestamp
        current_max: int = getattr(self, max_ts_attr)
        new_max: int = max(current_max, ts)
        setattr(self, max_ts_attr, new_max)

        # Evict entries older than window_ns relative to max seen timestamp
        while window and (new_max - window[0][0]) > window_ns:
            window.popleft()

        return sum(c for _, c in window)

    def _in_cooldown(self, rule_id: str, max_ts: int, cooldown_ns: int) -> bool:
        """True if this rule is still suppressed after its last alert."""
        last = self._last_alert_ts.get(rule_id, 0)
        if last == 0 or max_ts == 0:
            return False
        return (max_ts - last) < cooldown_ns

    def _record_alert(self, rule_id: str, max_ts: int) -> None:
        self._last_alert_ts[rule_id] = max_ts

    def _is_benign_path(self, path) -> bool:
            if path is None:
                return True
            if not path.startswith('/'):
                return True   
            return any(path.startswith(p) for p in self._BENIGN_PREFIXES)

    # ─────────────────────────────────────────────────────────────────
    # R01 — Mass File Deletion  (MITRE T1070)
    # ─────────────────────────────────────────────────────────────────

    def _r01_mass_deletion(self, features: dict, batch) -> List[Alert]:
        """
        Trigger: >15 unlink/unlinkat calls on non-benign paths in a 2s window.
        """
        suspicious = [
            s for s in batch.syscalls
            if s.name in ('unlink', 'unlinkat') and not self._is_benign_path(s.path)
        ]
        count = len(suspicious)

        window_total = self._update_window(
            self._unlink_window, batch.kernel_ts, count,
            self.R01_WINDOW_NS, '_r01_max_ts'
        )

        if window_total > 15:
            if self._in_cooldown('R01', self._r01_max_ts, self.R01_COOLDOWN_NS):
                return []

            self._record_alert('R01', self._r01_max_ts)
            return [Alert(
                rule_name   = 'R01_MASS_DELETION',
                severity    = 'CRITICAL',
                batch_index = batch.batch_index,
                kernel_ts   = batch.kernel_ts,
                description = (
                    f"Mass file deletion: {window_total} unlink/unlinkat calls "
                    f"on non-benign paths in "
                    f"{self.R01_WINDOW_NS // 1_000_000_000}s window"
                ),
                evidence    = {
                    'suspicious_this_batch': count,
                    'window_total':          window_total,
                    'sample_paths':          [s.path for s in suspicious[:5]],
                },
            )]
        return []

    # ─────────────────────────────────────────────────────────────────
    # R02 — Credential File Access  (MITRE T1003)
    # ─────────────────────────────────────────────────────────────────

    def _r02_credential_access(self, features: dict, batch) -> List[Alert]:
        accesses = [
            {'syscall': s.name, 'path': s.path, 'pid': s.pid}
            for s in batch.syscalls
            if s.name == 'openat'
            and s.path
            and any(s.path.startswith(p) for p in self._SENSITIVE_PATHS)
        ]

        if not accesses:
            return []

        ts = batch.kernel_ts
        if ts == 0:
            return []

        # Record first timestamp seen (startup reference)
        if self._r02_first_ts == 0:
            self._r02_first_ts = ts

        # Startup grace period — suppress initial daemon checks
        if (ts - self._r02_first_ts) < self.R02_STARTUP_GRACE_NS:
            return []

        # After grace period: filter PIDs already seen
        # System daemons reuse the same PID repeatedly — attacker uses new PIDs
        new_accesses = [
            a for a in accesses
            if a['pid'] not in self._r02_seen_pids
        ]

        if not new_accesses:
            return []

        # Record these PIDs as seen
        for a in new_accesses:
            self._r02_seen_pids.add(a['pid'])

        return [Alert(
            rule_name   = 'R02_CREDENTIAL_ACCESS',
            severity    = 'HIGH',
            batch_index = batch.batch_index,
            kernel_ts   = batch.kernel_ts,
            description = f"Access to credential file: {new_accesses[0]['path']}",
            evidence    = {'accesses': new_accesses},
        )]
 # ─────────────────────────────────────────────────────────────
# R03 — Sensitive File Enumeration  (MITRE T1083)
# ─────────────────────────────────────────────────────────────


    def _r03_sensitive_enumeration(self, features: dict, batch) -> List[Alert]:
        """
        Trigger: >5 recon-interesting /etc/ paths accessed in one batch.
        Uses a targeted whitelist of paths that normal desktop apps
        do not read but attackers enumerate during reconnaissance.
        """
        recon_accesses = [
            s for s in batch.syscalls
            if s.name == 'openat'
            and s.path
            and any(s.path.startswith(p) for p in self._R03_RECON_PATHS)
            and s.path not in self._r03_seen_paths
        ]

        count = len(recon_accesses)
        if count <= 5:
            return []

        if self._in_cooldown('R03', batch.kernel_ts, self.R03_COOLDOWN_NS):
            return []

        self._record_alert('R03', batch.kernel_ts)
        for s in recon_accesses:
            self._r03_seen_paths.add(s.path)

        return [Alert(
            rule_name   = 'R03_SENSITIVE_ENUMERATION',
            severity    = 'HIGH',
            batch_index = batch.batch_index,
            kernel_ts   = batch.kernel_ts,
            description = (
                f"Sensitive file enumeration: {count} recon-interesting "
                f"/etc/ paths accessed in one batch"
            ),
            evidence    = {
                'count':        count,
                'sample_paths': [s.path for s in recon_accesses[:5]],
            },
    )]

    # ─────────────────────────────────────────────────────────────────
    # R04 — Mass Chmod  (MITRE T1222)
    # ─────────────────────────────────────────────────────────────────

    def _r04_mass_chmod(self, features: dict, batch) -> List[Alert]:
        """
        Trigger: >10 chmod/fchmod/fchmodat calls on non-benign paths in one batch.
        fchmod(fd) has path=None → treated as benign (no path context).
        """
        suspicious = [
            s for s in batch.syscalls
            if s.name in ('chmod', 'fchmod', 'fchmodat')
            and not self._is_benign_path(s.path)
        ]

        if len(suspicious) <= 10:
            return []

        return [Alert(
            rule_name   = 'R04_MASS_CHMOD',
            severity    = 'MEDIUM',
            batch_index = batch.batch_index,
            kernel_ts   = batch.kernel_ts,
            description = (
                f"Mass permission change: {len(suspicious)} chmod calls "
                f"on non-benign paths in one batch"
            ),
            evidence    = {
                'count':        len(suspicious),
                'sample_paths': list({s.path for s in suspicious})[:5],
            },
        )]

    # ─────────────────────────────────────────────────────────────────
    # R05 — Ptrace Detected  (MITRE T1055)
    # ─────────────────────────────────────────────────────────────────

    def _r05_ptrace(self, features: dict, batch) -> List[Alert]:
        """
        Trigger: any ptrace syscall.
        ptrace is absent from all normal workloads. Any occurrence is notable.
        Severity LOW because legitimate debuggers (gdb, strace) also use ptrace.
        """
        ptrace_calls = [s for s in batch.syscalls if s.name == 'ptrace']
        if not ptrace_calls:
            return []

        return [Alert(
            rule_name   = 'R05_PTRACE_DETECTED',
            severity    = 'LOW',
            batch_index = batch.batch_index,
            kernel_ts   = batch.kernel_ts,
            description = "ptrace syscall detected — possible process injection or debugging",
            evidence    = {
                'count': len(ptrace_calls),
                'pids':  list({s.pid for s in ptrace_calls}),
            },
        )]
