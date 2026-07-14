#!/usr/bin/env python3
"""
diagnose_cpu_compute.py

Why did cpu_compute (near-pure computation) get mislabeled as mass_delete/
reverse_shell instead of cleanly going UNKNOWN? Hypothesis: it produces almost
no syscalls of its own, so its summed feature vector is dominated by SSH-session/
background overhead, leaving little distinctive signal.

Compares the 24 summed features of a cpu_compute run against a training
mass_delete run (the thing it got mislabeled as) and a training credential_dump
run (a known SSH-session attack), to see whether cpu_compute looks like
'a quiet session' rather than any real attack.
"""
import sys
from pathlib import Path
import numpy as np

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO)); sys.path.insert(0, str(REPO / 'parser'))
from log_parser import parse_log
from feature_extractor import extract_features

BASE = ['size','total_syscalls','unique_pids','unique_paths','unique_fds',
    'count_unlink','count_execve','count_chmod','count_clone','count_read',
    'count_write','count_openat','count_kill','count_ptrace','count_mmap',
    'count_mprotect','count_connect','count_socket','count_rename','count_setuid',
    'count_setgid','unique_syscall_types','sensitive_path_access','log_path_access']

def summed(run_path):
    s = np.zeros(len(BASE))
    nb = 0
    for b in parse_log(str(run_path)):
        f = extract_features(b)
        for i,k in enumerate(BASE):
            s[i] += float(int(f[k]))
        nb += 1
    return s, nb

def main():
    samples = {
        'cpu_compute':     REPO/'eval'/'ood_data'/'cpu_compute'/'run_001.txt',
        'mass_delete(trn)':REPO/'eval'/'optionc_data'/'mass_delete'/'run_001.txt',
        'cred_dump(trn)':  REPO/'eval'/'optionc_data'/'credential_dump'/'run_001.txt',
    }
    vecs = {}
    print("Loading sample runs...\n")
    for name, p in samples.items():
        if not p.exists():
            print(f"  MISSING: {p}"); continue
        v, nb = summed(p)
        vecs[name] = v
        print(f"  {name:<18} {nb} batches")
    print()

    # Show the syscall-count features side by side (the discriminative ones)
    hdr = f"{'feature':<22}" + "".join(f"{n:>18}" for n in vecs)
    print(hdr); print('-'*len(hdr))
    for i, k in enumerate(BASE):
        row = f"{k:<22}" + "".join(f"{vecs[n][i]:>18.0f}" for n in vecs)
        print(row)

    # The key comparison: is cpu_compute's attack-signature near zero?
    print("\n=== Key discriminative syscalls (cpu_compute should be ~0 on these) ===")
    for k in ['count_unlink','count_chmod','count_execve','count_connect','count_socket']:
        i = BASE.index(k)
        line = f"  {k:<18}"
        for n in vecs:
            line += f"  {n}={vecs[n][i]:.0f}"
        print(line)

    if 'cpu_compute' in vecs and 'cred_dump(trn)' in vecs:
        cpu, cred = vecs['cpu_compute'], vecs['cred_dump(trn)']
        oi = BASE.index('count_openat'); ri = BASE.index('count_read')
        print(f"\n=== Is cpu_compute just session overhead? ===")
        print(f"  cpu_compute openat={cpu[oi]:.0f} read={cpu[ri]:.0f}  "
              f"(vs cred_dump openat={cred[oi]:.0f} read={cred[ri]:.0f})")
        print(f"  If cpu_compute's openat/read dominate its vector and the")
        print(f"  attack-specific counts (unlink/chmod/execve) are ~0, then it")
        print(f"  looks like a generic session -> classifier has no real signal.")

if __name__ == '__main__':
    main()
