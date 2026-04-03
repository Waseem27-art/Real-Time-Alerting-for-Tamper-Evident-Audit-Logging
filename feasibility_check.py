"""
feasibility_check.py
Compares a normal Nitro log against one or more attack/abnormal logs.
Answers: Are the logs distinguishable at the content level?

This is the most important script for the first supervisor meeting.
Your co-supervisor raised this exact question: "Can you see whether they
are actually different?"

Usage:
    python3 feasibility_check.py logs/normal_baseline.log logs/attack_mass_delete.log
    python3 feasibility_check.py logs/normal_baseline.log logs/a1.log logs/a2.log
"""

import sys
import os
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'parser'))

from log_parser import parse_log
from feature_extractor import extract_all_features


def summarise(filepath: str) -> dict:
    """Compute aggregate statistics for one log file."""
    print(f"  Reading {filepath}...")
    batches  = parse_log(filepath)
    features = extract_all_features(batches)

    # Aggregate syscall counts across all batches
    all_syscalls = []
    for b in batches:
        all_syscalls.extend(b.syscall_names)
    syscall_dist = Counter(all_syscalls)

    # Aggregate path accesses
    all_paths = []
    for b in batches:
        all_paths.extend(b.unique_paths)

    # Per-batch stats (using pre-computed features)
    total_syscalls = [f['total_syscalls']  for f in features]
    unlink_counts  = [f['count_unlink']    for f in features]   # includes unlinkat
    execve_counts  = [f['count_execve']    for f in features]   # includes execveat
    chmod_counts   = [f['count_chmod']     for f in features]   # includes fchmod/fchmodat
    sensitive_hits = [f['sensitive_path_access'] for f in features]
    log_path_hits  = [f['log_path_access'] for f in features]

    return {
        'file'              : os.path.basename(filepath),
        'total_batches'     : len(batches),
        'total_syscalls'    : len(all_syscalls),
        'unique_pids'       : len({pid for b in batches for pid in b.unique_pids}),
        'top_syscalls'      : syscall_dist.most_common(8),
        'avg_syscalls_batch': (sum(total_syscalls) / len(total_syscalls)
                               if total_syscalls else 0),
        'max_syscalls_batch': max(total_syscalls) if total_syscalls else 0,
        # unlink counts already include unlinkat (via feature_extractor fix)
        'total_unlinks'     : sum(unlink_counts),
        'max_unlinks_batch' : max(unlink_counts) if unlink_counts else 0,
        # execve counts already include execveat
        'total_execve'      : sum(execve_counts),
        'max_execve_batch'  : max(execve_counts) if execve_counts else 0,
        # chmod counts already include fchmod + fchmodat
        'total_chmod'       : sum(chmod_counts),
        'max_chmod_batch'   : max(chmod_counts) if chmod_counts else 0,
        'sensitive_batches' : sum(sensitive_hits),
        'log_path_batches'  : sum(log_path_hits),
        'unique_paths'      : len(set(all_paths)),
        'sensitive_paths_found': sorted({
            p for p in set(all_paths)
            if any(s in p for s in ['/etc/shadow', '/etc/passwd',
                                     '/etc/sudoers', '/root/', '/.ssh/'])
        }),
    }


def print_comparison(summaries: list):
    """Print a side-by-side comparison table."""
    col_width = 22
    labels = [s['file'][:col_width] for s in summaries]
    header = f"{'Metric':<38}" + "".join(f"{l:<{col_width}}" for l in labels)

    divider = "=" * (38 + col_width * len(summaries))
    print()
    print(divider)
    print(header)
    print(divider)

    metrics = [
        ('Total batches',             lambda s: s['total_batches']),
        ('Total syscalls',            lambda s: s['total_syscalls']),
        ('Unique PIDs',               lambda s: s['unique_pids']),
        ('Avg syscalls/batch',        lambda s: f"{s['avg_syscalls_batch']:.1f}"),
        ('Max syscalls in 1 batch',   lambda s: s['max_syscalls_batch']),
        ('Total unlink+unlinkat',     lambda s: s['total_unlinks']),
        ('Max unlinks in 1 batch',    lambda s: s['max_unlinks_batch']),
        ('Total execve+execveat',     lambda s: s['total_execve']),
        ('Max execve in 1 batch',     lambda s: s['max_execve_batch']),
        ('Total chmod+fchmod+fchmodat', lambda s: s['total_chmod']),
        ('Sensitive path access',     lambda s: s['sensitive_batches']),
        ('Log directory access',      lambda s: s['log_path_batches']),
        ('Unique paths seen',         lambda s: s['unique_paths']),
    ]

    for label, getter in metrics:
        row = f"{label:<38}"
        for s in summaries:
            val = str(getter(s))
            row += f"{val:<{col_width}}"
        print(row)

    print(divider)
    print()

    # Sensitive path details
    for s in summaries:
        if s['sensitive_paths_found']:
            print(f"[!] SENSITIVE PATHS in {s['file']}:")
            for p in s['sensitive_paths_found']:
                print(f"    {p}")
    print()

    # Top syscall bar chart
    print("TOP 8 SYSCALLS PER FILE:")
    for s in summaries:
        print(f"\n  {s['file']}:")
        for name, count in s['top_syscalls']:
            bar = '█' * min(40, count // max(1, s['total_syscalls'] // 400))
            print(f"    {name:<15} {count:>8}  {bar}")


def main():
    if len(sys.argv) < 3:
        print("Usage: python3 feasibility_check.py <normal_log> <attack_log1> [...]")
        print("Example: python3 feasibility_check.py logs/normal_baseline.log "
              "logs/attack_mass_delete.log")
        sys.exit(1)

    log_files = sys.argv[1:]
    print(f"\nAnalysing {len(log_files)} log files...")
    summaries = [summarise(f) for f in log_files]
    print_comparison(summaries)


if __name__ == '__main__':
    main()
