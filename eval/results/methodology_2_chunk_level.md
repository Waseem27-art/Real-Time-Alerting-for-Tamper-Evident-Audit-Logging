> **⚠️ SUPERSEDED AND WITHDRAWN — invalid methodology. Never cite these figures.**
> **The chunk-level methodology was rejected by Dr. Le on 8 June 2026 as
> methodologically invalid.** Splitting an attack run into fixed 60s chunks
> reintroduces the labeling problem the evaluation was meant to avoid: the
> preamble and postamble chunks of an attack run contain no attack activity but
> are labelled "attack" anyway. This report's own Setup section concedes the
> labels are **"TEMPORARY (rule-derived)"**, and its Notes state the scheme
> explicitly: *"all chunks of attack runs marked 'attack', all chunks of normal
> slices marked 'normal'"* — i.e. the run-level label is propagated to every
> chunk, so an attack run's preamble and postamble chunks are mislabelled by
> construction rather than being derived from ground truth.
> **The headline MCC 0.917 is therefore inflated by construction** and is not a
> valid measurement of anything. It is retained solely as the record of a
> methodology that was tried and withdrawn; that withdrawal is itself part of the
> thesis narrative (it is what motivated the Option C ground-truth recollection).
> This report also predates Option C: 700 runs over **7 attack types**, strict
> Stage-1 model. The valid final result is **MCC 0.983** — see
> `stage1_confusion_matrix.md`.

# Methodology 2 (corrected): Chunk-Level Detection

Each run/slice is split into discrete non-overlapping 60s chunks. Tails shorter than 60s are kept as sub-60s chunks. Each chunk is classified independently; run-level rollup is 'attack if any chunk fired'.

## Setup
- Attack runs: 700
- Normal slices: 700
- Total chunks: 4000 (2000 attack, 2000 normal)
- Chunk duration: 60s discrete (non-overlapping), tail < 60s kept
- Labels: TEMPORARY (rule-derived) — pending Dr. Le's labeling decision

## Chunk-Level Results

| Attack type | TP | FN | FP | TN | P | R | F1 | MCC | Acc |
|---|---|---|---|---|---|---|---|---|---|
| credential_dump | 400 | 0 | 24 | 376 | 0.943 | 1.000 | 0.971 | 0.942 | 0.970 |
| kill_chain | 400 | 0 | 32 | 368 | 0.926 | 1.000 | 0.962 | 0.923 | 0.960 |
| mass_delete | 200 | 0 | 12 | 188 | 0.943 | 1.000 | 0.971 | 0.942 | 0.970 |
| nmap_recon | 198 | 2 | 12 | 188 | 0.943 | 0.990 | 0.966 | 0.931 | 0.965 |
| reverse_shell | 200 | 0 | 11 | 189 | 0.948 | 1.000 | 0.973 | 0.946 | 0.973 |
| sensitive_enum | 199 | 1 | 9 | 191 | 0.957 | 0.995 | 0.975 | 0.951 | 0.975 |
| ssh_bruteforce | 360 | 40 | 25 | 375 | 0.935 | 0.900 | 0.917 | 0.838 | 0.919 |
| **OVERALL** | **1957** | **43** | **125** | **1875** | **0.940** | **0.979** | **0.959** | **0.917** | **0.958** |

## Run-Level Rollup

| Attack type | TP | FN | FP | TN | P | R | F1 | MCC | Acc |
|---|---|---|---|---|---|---|---|---|---|
| credential_dump | 100 | 0 | 15 | 85 | 0.870 | 1.000 | 0.930 | 0.860 | 0.925 |
| kill_chain | 100 | 0 | 20 | 80 | 0.833 | 1.000 | 0.909 | 0.816 | 0.900 |
| mass_delete | 100 | 0 | 10 | 90 | 0.909 | 1.000 | 0.952 | 0.905 | 0.950 |
| nmap_recon | 100 | 0 | 12 | 88 | 0.893 | 1.000 | 0.943 | 0.886 | 0.940 |
| reverse_shell | 100 | 0 | 9 | 91 | 0.917 | 1.000 | 0.957 | 0.914 | 0.955 |
| sensitive_enum | 100 | 0 | 9 | 91 | 0.917 | 1.000 | 0.957 | 0.914 | 0.955 |
| ssh_bruteforce | 100 | 0 | 14 | 86 | 0.877 | 1.000 | 0.935 | 0.869 | 0.930 |
| **OVERALL** | **700** | **0** | **89** | **611** | **0.887** | **1.000** | **0.940** | **0.880** | **0.936** |

## Notes
- Primary metric: MCC (Yao & Shepperd 2021).
- Labels are TEMPORARY: all chunks of attack runs marked 'attack', all chunks of normal slices marked 'normal'. This will be replaced once labeling approach is decided (Option A: per-type manual inspection of 3-5 representative runs, or Option B: derived from attack script timestamps).
- Per-chunk discrimination within attack runs (preamble = normal, burst = attack) requires the proper labels; current chunk-level FNs are partly an artifact of mislabeled normal preamble/postamble chunks within attack runs.
- Detector state is preserved across chunks within a run (continuous detection); chunks discretize only the evaluation axis, not the detector internals.
- ML signal counted at per-batch level (raw isolation forest predictions), unit-comparable to per-batch rule alerts.
