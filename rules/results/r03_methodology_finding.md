# R03 Methodology Finding — For Discussion

## TL;DR

The per-rule evaluation showed R03 firing on 100% of every attack type. On investigation this turned out to be misleading: R03 is detecting the SSH session establishment that delivers each attack, not the attack's sensitive-file enumeration. Two attempted fixes shifted but did not eliminate the issue. The deeper finding is that path-based rules cannot distinguish system reads (sshd/PAM during session setup) from attacker reads on the same paths — and our dataset has a structural confound where every attack is SSH-delivered, so attack ≡ SSH session establishment in this data.

## Investigation Trail

**Initial result (committed):** Per-rule evaluation reported R03 detecting 100% of every attack type. R01 and R02 fired on their intended targets cleanly. R04 and R05 fired 0%.

**First diagnostic (`r03_origin_analysis.py`):** Sampled 10 runs per attack type, recorded R03's first-fire position and the paths in the alert evidence. Result: every R03 alert across all 7 attack types was triggered by exactly three paths — `/etc/ssh/ssh_host_rsa_key`, `/etc/ssh/ssh_host_ecdsa_key`, `/etc/ssh/ssh_host_rsa_key.pub`. These are sshd's own host keys, read on every incoming connection. The orchestration SSH (sshpass from the attacker VM) tripped R03 at the start of every run; the 30-second cooldown and path-deduplication then suppressed any later attack-driven fires.

**First attempted fix:** Replaced the broad `/etc/ssh/` prefix in R03's path list with `/etc/ssh/sshd_config` and `/etc/ssh/ssh_config` (config files an attacker might enumerate but sshd does not access during connection setup). Re-ran the per-rule evaluation: R03 dropped to 4% on `sensitive_enum`, 0% on every other attack. Too strict.

**Second diagnostic (`r03_path_distribution.py`):** For three sensitive_enum runs, mapped the time distribution of recon-path openat calls. Result: each batch contained at most 3 recon-path opens (below R03's `>5` threshold), but 17–20 opens accumulated within any 5-second sliding window. The rule's per-batch design only ever fired on sshd's burst of host-key reads — actual attacker enumeration spreads across batches and never hit the per-batch threshold.

**Second attempted fix:** Redesigned R03 to use a 5-second sliding window for accumulation (mirroring R01's design). Re-ran `r03_origin_analysis.py` to verify. Result: R03 now fires 10/10 on attacks that establish SSH sessions (mass_delete, credential_dump, sensitive_enum, reverse_shell, kill_chain), but the paths firing the rule are `/etc/hosts.allow`, `/etc/hosts.deny`, `/etc/environment`, `/etc/environment.d/*`, `/etc/bash.bashrc` — i.e. the standard set of files read during SSH session setup (TCP wrappers, PAM environment modules, bash startup). Attacks that don't establish a session (`ssh_bruteforce` 1/10, `nmap_recon` 1/10) don't trigger R03.

The five different attack types fire R03 on the same five paths in the same proportions, despite having very different attack behaviours. R03 is detecting "successful SSH session established," not the attack itself. The attack's actual reads (e.g. `cat /etc/crontab` in `sensitive_enum`) get added to `_r03_seen_paths` after the session-setup alert fires and are suppressed by cooldown.

## The Underlying Issue

Path-based rules cannot syscall-distinguish "sshd reads /etc/hosts.allow during TCP-wrappers check" from "attacker reads /etc/hosts.allow maliciously" — the syscalls are identical. The only signal that separates them is process context (sshd vs bash/cat), which our log parser does not currently extract (it records PID but not COMM).

The dataset compounds this: all 700 attack runs are SSH-delivered, so attack onset coincides temporally with SSH session establishment. R03 fires reliably on every successful attack, but the signal it is detecting is "SSH login established," not "sensitive enumeration." We cannot separate the two empirically with this dataset.

## Questions For The Meeting

1. **Reframe R03 honestly?** Document R03 as a "successful SSH-session-establishment detector" 

2. **Add process context to the parser?** Extracting COMM (process name) would let R03 filter out `sshd`/`pam` and fire only on attacker-spawned processes (`bash`, `cat`). Non-trivial change but addresses the root cause.

3. **Live with the dataset confound?** In our current dataset attack ≡ SSH delivery, so syscall-level detection of one detects the other. Discuss as a known evaluation limitation in the thesis.

4. **Restructure R03?** Different threshold (e.g. >10 unique paths in window) or different recon path list could move the needle, but the fundamental syscall-equivalence issue remains.

## Current Code State

- `rules/rule_detector.py` is back to the version pushed at commit `8ca4d82` (broad `/etc/ssh/` prefix, per-batch threshold). The speculative path-narrowing and time-window changes have been reverted pending supervisor direction.
- `rules/r03_origin_analysis.py` and `rules/r03_path_distribution.py` retained as the investigation record.
