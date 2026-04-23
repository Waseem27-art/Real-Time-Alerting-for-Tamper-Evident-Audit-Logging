# THesis Attack Training Dataset
##dataset link: https://uniluxembourg-my.sharepoint.com/:f:/g/personal/024420060f_uni_lu/IgBmHr8NPa1dSLrFbGb43AAPAc6MTh0eixM70bM9GaWKPPI?e=HTgRQ2
## Overview
700 labelled Nitro log captures from real attacks performed by a Kali attacker VM
against an Ubuntu victim VM running Nitro eBPF monitoring.

## Collection Setup
- Attacker: Kali Linux VM (192.168.122.232)
- Victim: Ubuntu 22.04 VM with Nitro (192.168.122.221)
- Network: libvirt default bridge
- Methodology: Approach 2 (real attack tools, custom vulnerable setup)

## Attack Types

| Attack | Runs | Tool | MITRE | Rules Triggered |
|---|---|---|---|---|
| mass_delete | 100 | sshpass + Python | T1070 | R01 + R03 |
| credential_dump | 100 | sshpass + cat | T1003 | R02 × 8-10, R03 |
| ssh_bruteforce | 100 | Hydra | T1110 + T1003 | R02 × 8-10, R03 |
| sensitive_enum | 100 | sshpass + cat | T1083 | R03 |
| reverse_shell | 100 | netcat + bash | T1059 | R03 |
| nmap_recon | 100 | nmap -sV | T1046 | R03 |
| kill_chain | 100 | Combined | T1003 + T1070 + T1083 | R01 + R02 × 10 + R03 |

## Raw Data Location
Logs stored at: /mnt/host_storage/collected/ (virtiofs mount from host)
Not committed to git due to size (7.3GB total).

## File Naming
`<attack_type>/run_<N>.txt` — one complete Nitro capture per file.

## Labels
All files in `<attack_type>/` subdirectories: ATTACK (label=1)
Corresponding normal data: `logs/normal_baseline_15min.txt` (label=0)

## Statistics

| Metric | Value |
|---|---|
| Total runs | 700 |
| Total batches (approx) | ~820,000 |
| Total size | 7.3 GB |
| Average batches per run | ~1,170 |
| Failures during collection | 0 |

## Detection Validation (Spot Checks)

Sample runs verified to produce expected rule alerts:
- mass_delete: R01 CRITICAL + R03 HIGH
- credential_dump: R02 × 8-10 + R03 HIGH
- ssh_bruteforce: R02 × 8-10 + R03 HIGH (Hydra triggers PAM on each attempt)
- sensitive_enum: R03 HIGH
- reverse_shell: R03 HIGH (SSH host key reads)
- nmap_recon: R03 HIGH (nmap -sV triggers SSH banner reads)
- kill_chain: R01 + R02 × 10 + R03 (rich combined signal)

## Collection Infrastructure
- Orchestration: SSH with dedicated key pair
- Collection script: `collect.sh` (v2)
- Master script: `run_all.sh`
- Attack scripts: `attacks/*.sh`
- Safety: 100MB/run cap, disk usage monitoring, multi-pass Nitro kill
