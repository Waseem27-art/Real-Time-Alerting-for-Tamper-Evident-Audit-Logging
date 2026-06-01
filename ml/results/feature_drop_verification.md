# Feature Drop Verification

## Methodology

Permutation
importance shows what features the model relies on; dropping
those features verifies that the model genuinely does not need
them. Three drop sets are tested:

- **control**: all 24 features (no drop).
- **drop_sensitive**: drop only `sensitive_path_access`. This is the architecturally significant test — the hand-crafted feature that drives R02 and R03 and ranked 16th in permutation importance.
- **drop_low_importance**: drop all 9 features with permutation importance < 0.001 — a model-simplification test.

For each set, a fresh Isolation Forest is trained on the normal
data only (contamination=0.001, random_state=42) and evaluated
on the full labelled dataset.

## Results

### Run-level detection per attack type (N=10 threshold)

| Set | # Features | mass_delete | credential_dump | ssh_bruteforce | sensitive_enum | reverse_shell | nmap_recon | kill_chain |
|---|---|---|---|---|---|---|---|---|
| control | 24 | 99.0% | 100.0% | 95.0% | 95.0% | 91.0% | 2.0% | 100.0% |
| drop_sensitive | 23 | 99.0% | 100.0% | 100.0% | 98.0% | 97.0% | 5.0% | 100.0% |
| drop_low_importance | 15 | 94.0% | 100.0% | 100.0% | 87.0% | 81.0% | 2.0% | 100.0% |

### Batch-level F1 (control comparison)

| Set | Batch-level F1 |
|---|---|
| control | 0.0167 |
| drop_sensitive | 0.0196 |
| drop_low_importance | 0.0163 |

## Interpretation

If the **drop_sensitive** set produces detection rates indistinguishable from **control**, the ML model genuinely does not use `sensitive_path_access` — confirming that rules (which rely heavily on this feature) and ML (which ignores it) operate on disjoint signal patterns. This is direct empirical support for the tiered architecture claim.

If the **drop_low_importance** set also produces equivalent detection, the model can be simplified to ~15 features without loss — useful for the future-work section.
