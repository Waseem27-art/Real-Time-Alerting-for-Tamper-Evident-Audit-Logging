# **Real-Time Alerting for Tamper-Evident Audit Logging**

Master's thesis — University of Luxembourg
Student: Muhammed Waseem Villan | Supervisor: Domeninco Bianculli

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
│   ├── log_parser.py        # Parses Nitro batch log format
│   └── feature_extractor.py # Converts batches to feature vectors
├── rules/
│   └── rule_detector.py     # Rule-based detector (MITRE ATT&CK mapped)
├── pipeline.py              # 4-stage detection pipeline
├── daemon.py                # Real-time tail-based alerting daemon
├── feasibility_check.py     # Log distinguishability analysis
└── run_evaluation.py        # Batch evaluation runner
```

## Detection Rules

| Rule | Trigger | Severity | MITRE |
|------|---------|----------|-------|
| R01_MASS_DELETION | >15 unlinks in 2s window | CRITICAL | T1070 |
| R02_CREDENTIAL_ACCESS | Any access to /etc/shadow, /etc/sudoers | HIGH | T1003 |
| R03_EXECVE_BURST | >5 execve in 2s window | HIGH | T1059 |
| R04_MASS_CHMOD | >10 chmod on non-benign paths | MEDIUM | T1222 |
| R06_PTRACE_DETECTED | Any ptrace call | LOW | T1055 |

## Usage
```bash
# Run against a log file
python3 pipeline.py logs/normal_baseline.log

# Run full evaluation
python3 run_evaluation.py

# Real-time daemon
python3 daemon.py /tmp/nitro_live.txt
```

## Status

- [x] Log parser (all 20+ Nitro field types)
- [x] Feature extractor (syscall variant merging)
- [x] 5 detection rules, MITRE ATT&CK mapped
- [x] 0 false positives on 9,115-batch normal baseline
- [x] Real-time daemon tested live
- [ ] ML phase (Isolation Forest, One-Class SVM) — Month 2
- [ ] Deployment comparison (userspace vs in-kernel) — Month 3
