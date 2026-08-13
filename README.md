# **Real-Time Alerting for Tamper-Evident Audit Logging**

Master's thesis — Master in Cybersecurity and Cyber Defence (MCYSD), University of Luxembourg
Author: Muhammed Waseem Villan

## Overview

This is a detection and alerting layer built on top of the [Nitro](https://github.com/DART-Laboratory/Nitro.git) 
tamper-evident audit logging framework. It addresses Nitro's Limitation #1: 
the system is post-mortem only, with no real-time alerting.

## Architecture
```
Nitro (kernel, eBPF) → batched log → parser → feature extractor → detector → alert
```

## Project Structure
```
nitro_detector/
├── parser/
│   ├── log_parser.py         # Parses Nitro batch log format
│   └── feature_extractor.py  # Converts batches to feature vectors (24 features)
├── rules/
│   └── rule_detector.py      # Rule-based detector (MITRE ATT&CK mapped)
├── ml/
│   ├── detector/
│   │   └── ml_detector.py    # Isolation Forest detector + windowed correlation
│   ├── train_if_optionc.py   # Stage 1: trains the Isolation Forest
│   ├── train_classifier.py   # Stage 2: trains the attack-type classifier
│   └── results/              # Trained models + metadata (tracked)
├── eval/
│   ├── build_optionc_runs.py # Builds the L=12s compressed runs
│   ├── two_stage_pipeline.py # Offline Stage 1 → Stage 2 evaluation
│   ├── methodology_*.py      # Run / window / chunk-level evaluations (MCC)
│   └── results/              # Reported numbers + optionc_manifest.csv
├── pipeline.py               # Detection pipeline (tiered/ensemble/ml-only/rules)
├── daemon.py                 # Real-time tail-based alerting daemon
├── daemon_two_stage.py       # Real-time two-stage daemon (IF gate → RF type)
├── feasibility_check.py      # Log distinguishability analysis
└── run_evaluation.py         # Batch evaluation runner
```

## Setup
```bash
python3 -m pip install -r requirements.txt
```
Versions are pinned: the detectors load pickled scikit-learn models via
`joblib`, so a different scikit-learn release may fail to unpickle them.

## Detection Rules

| Rule | Trigger | Severity | MITRE |
|------|---------|----------|-------|
| R01_MASS_DELETION | >15 unlinks in 2s window | CRITICAL | T1070 |
| R02_CREDENTIAL_ACCESS | Any access to /etc/shadow, /etc/sudoers | HIGH | T1003 |
| R03_SENSITIVE_ENUMERATION | >5 recon-interesting /etc/ paths in one batch | HIGH | T1083 |
| R04_MASS_CHMOD | >10 chmod on non-benign paths | MEDIUM | T1222 |
| R05_PTRACE_DETECTED | Any ptrace call | LOW | T1055 |

> **Note on R03.** R03 is confounded in the current dataset: because every attack
> run is delivered over SSH, sshd's own session-setup reads (host keys, PAM,
> TCP wrappers) land in the same recon-path set that R03 watches, and the parser
> records PID but not COMM — so they are syscall-indistinguishable from attacker
> enumeration. R03's detection numbers should be read with this in mind. See
> `rules/results/r03_methodology_finding.md` for the full analysis.

## Usage
```bash
# Run against a log file
python3 pipeline.py logs/normal_dataset.log

# Run full evaluation
python3 run_evaluation.py

# Real-time daemon
python3 daemon.py /tmp/nitro_live.txt
```

## Status

- [x] Log parser (all 20+ Nitro field types)
- [x] Feature extractor (syscall variant merging)
- [x] 5 detection rules, MITRE ATT&CK mapped
- [x] 0 false positives on 9,115-batch normal dataset
- [x] Real-time daemon tested live
- [x] ML phase — Isolation Forest anomaly detector with windowed correlation
- [x] Two-stage pipeline — Stage 1 Isolation Forest gate → Stage 2 Random Forest
      attack-type classifier (UNKNOWN below tau=0.40), live in `daemon_two_stage.py`
- [x] Evaluation at run / window / chunk level, reported with MCC

## Future Work (out of scope for this thesis)

- Deployment comparison: userspace tail-based detection (this work) vs in-kernel
  eBPF/LSM detection — deferred, as it requires modifying Nitro's kernel-side
  probe and was not needed to answer the thesis's research questions.

## License

This project is licensed under the GNU General Public License v3.0. See
[LICENSE](LICENSE) for the full text.

The underlying [Nitro](https://github.com/DART-Laboratory/Nitro.git) logging
framework is a separate project, also licensed under GPLv3, and is not
redistributed here.
