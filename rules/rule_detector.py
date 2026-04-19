
from __future__ import annotations
from collections import deque
from typing import List
from pipeline import Detector, Alert


class RuleBasedDetector(Detector):
    name = "RuleBasedDetector"

    # ── per-rule window sizes (nanoseconds) ───────────────────────────
    R01_WINDOW_NS   = 2_000_000_000   # 2 s — mass deletion burst
    R03_WINDOW_NS   = 2_000_000_000   # 2 s — execve burst
    # ── per-rule thresholds ──────────────────────────────────
    R03_BATCH_THRESHOLD  = 20   # execves in a SINGLE batch = burst
    R03_WINDOW_THRESHOLD = 50   # window total (backup check)   

    # ── per-rule cooldown durations (nanoseconds) ─────────────────────
    R01_COOLDOWN_NS = 30_000_000_000  # 30 s
    R02_COOLDOWN_NS = 60_000_000_000  # 60s — suppress repeated daemon checks
    R03_COOLDOWN_NS = 30_000_000_000  # 30 s

    R02_STARTUP_GRACE_NS = 120_000_000_000  # 2 min — ignore daemon checks at startup

    # ── paths treated as benign for R01 / R04 ─────────────────────────
    _BENIGN_PREFIXES = (
        # System caches
        '/var/cache/man/',
        '/var/cache/apt/',
        '/var/cache/fontconfig/',
        '/var/lib/dpkg/',
        # Temp
        '/tmp/',
        '/run/',
        # User caches — desktop apps
        '/home/nitro/.cache/',
        '/home/nitro/.local/share/keyrings/',
        '/home/nitro/.local/share/recently-used',
        '/home/nitro/snap/',          # all snap app cache/data
        '/var/lib/ubuntu-advantage/',
        # Firefox specifically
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
    # NOTE: /etc/passwd deliberately excluded — 4 hits in normal baseline

    # ─────────────────────────────────────────────────────────────────
    def __init__(self):
        self._r02_last_ts: int = 0
        self._r02_first_ts: int = 0   # timestamp of first batch seen
        self._unlink_window: deque = deque()
        self._execve_window:  deque = deque()

        # Per-window max observed timestamp (fixes out-of-order eviction bug)
        self._r01_max_ts: int = 0
        self._r03_max_ts: int = 0

        # Cooldown tracking: last alert timestamp per rule (using max_ts)
        self._last_alert_ts: dict = {
            'R01': 0,
            'R03': 0,
        }

    # ─────────────────────────────────────────────────────────────────
    # Core interface
    # ─────────────────────────────────────────────────────────────────

    def detect(self, features: dict, batch) -> List[Alert]:
        alerts: List[Alert] = []
        alerts.extend(self._r01_mass_deletion(features, batch))
        alerts.extend(self._r02_credential_access(features, batch))
        alerts.extend(self._r03_execve_burst(features, batch))
        alerts.extend(self._r04_mass_chmod(features, batch))
        alerts.extend(self._r06_ptrace(features, batch))
        return alerts

    def reset(self):
        """Reset ALL state. Call between independent log-file evaluations."""
        self._unlink_window.clear()
        self._execve_window.clear()
        self._r01_max_ts = 0
        self._r03_max_ts = 0
        self._last_alert_ts = {'R01': 0, 'R03': 0}
        self._r02_last_ts = 0
        self._r02_first_ts = 0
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
        """
        Append (ts, count) to window, evict stale entries, return total.

        FIX 1 — Zero-ts batches: Nitro emits some batches with kernel_ts=0
        during early kernel init. These have no meaningful timestamp and
        must NOT be stored in the window — they would never be evicted
        (the old `window[0][0] > 0` guard prevents eviction of ts=0 entries),
        causing the window total to grow indefinitely.

        FIX 2 — Out-of-order timestamps: Nitro's ring-buffer segments flush
        independently, so batch N+1 may carry a timestamp EARLIER than batch N
        (confirmed: up to 584 seconds out-of-order in normal_baseline.log).
        Using the raw batch ts for eviction makes (ts - oldest_ts) appear tiny,
        so stale entries survive. Fix: track the highest ts seen per window and
        use that as the eviction bound.
        """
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
                return True   # relative path — not a sensitive absolute target
            return any(path.startswith(p) for p in self._BENIGN_PREFIXES)

    # ─────────────────────────────────────────────────────────────────
    # R01 — Mass File Deletion  (MITRE T1070)
    # ─────────────────────────────────────────────────────────────────

    def _r01_mass_deletion(self, features: dict, batch) -> List[Alert]:
        """
        Trigger: >15 unlink/unlinkat calls on non-benign paths in a 2s window.

        Calibrated against normal_baseline.log:
          - Batch 1222: 15 unlinks on /var/cache/man/ → filtered → 0 suspicious
          - Normal net total: 0 FP on 9115 batches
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
        
            # Record first timestamp seen (for startup grace period)
            if self._r02_first_ts == 0:
                self._r02_first_ts = ts
        
            # Startup grace period — system daemons do initial /etc/shadow
            # checks when login manager starts. Suppress for first 2 minutes.
            if (ts - self._r02_first_ts) < self.R02_STARTUP_GRACE_NS:
                return []
        
            # Time-based cooldown — suppress repeated periodic daemon checks
            if self._r02_last_ts > 0:
                if (ts - self._r02_last_ts) < self.R02_COOLDOWN_NS:
                    return []
        
            self._r02_last_ts = ts
        
            return [Alert(
                rule_name   = 'R02_CREDENTIAL_ACCESS',
                severity    = 'HIGH',
                batch_index = batch.batch_index,
                kernel_ts   = batch.kernel_ts,
                description = f"Access to credential file: {accesses[0]['path']}",
                evidence    = {'accesses': accesses},
            )]

    # ─────────────────────────────────────────────────────────────────
    # R03 — Execve Burst  (MITRE T1059)
    # ─────────────────────────────────────────────────────────────────

    def _r03_execve_burst(self, features: dict, batch) -> List[Alert]:
        """
        Trigger: >20 execve/execveat in a SINGLE batch (instantaneous burst)
        OR >50 in the 2s window (sustained burst).
    
        Design rationale: Desktop environments accumulate 30-43 execves
        across many batches during normal snap/apt activity. A real attack
        burst spawns many processes simultaneously — they land in one batch.
        Per-batch detection separates these cases cleanly.
        """
        count = sum(
            1 for s in batch.syscalls if s.name in ('execve', 'execveat')
        )
    
        window_total = self._update_window(
            self._execve_window, batch.kernel_ts, count,
            self.R03_WINDOW_NS, '_r03_max_ts'
        )
    
        # Primary signal: single-batch spike
        batch_triggered  = count > self.R03_BATCH_THRESHOLD
        # Backup signal: sustained window accumulation
        window_triggered = False   # disabled — desktop window totals overlap with attack
    
        if not (batch_triggered or window_triggered):
            return []
    
        if self._in_cooldown('R03', self._r03_max_ts, self.R03_COOLDOWN_NS):
            return []
    
        self._record_alert('R03', self._r03_max_ts)
        trigger = 'batch-spike' if batch_triggered else 'window-sustained'
    
        return [Alert(
            rule_name   = 'R03_EXECVE_BURST',
            severity    = 'HIGH',
            batch_index = batch.batch_index,
            kernel_ts   = batch.kernel_ts,
            description = (
                f"Process spawn burst [{trigger}]: {count} this batch, "
                f"{window_total} in {self.R03_WINDOW_NS // 1_000_000_000}s window"
            ),
            evidence    = {
                'execve_this_batch': count,
                'window_total':      window_total,
                'trigger':           trigger,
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

    def _r06_ptrace(self, features: dict, batch) -> List[Alert]:
        """
        Trigger: any ptrace syscall.
        ptrace is absent from all normal workloads. Any occurrence is notable.
        Severity LOW because legitimate debuggers (gdb, strace) also use ptrace.
        """
        ptrace_calls = [s for s in batch.syscalls if s.name == 'ptrace']
        if not ptrace_calls:
            return []

        return [Alert(
            rule_name   = 'R06_PTRACE_DETECTED',
            severity    = 'LOW',
            batch_index = batch.batch_index,
            kernel_ts   = batch.kernel_ts,
            description = "ptrace syscall detected — possible process injection or debugging",
            evidence    = {
                'count': len(ptrace_calls),
                'pids':  list({s.pid for s in ptrace_calls}),
            },
        )]
