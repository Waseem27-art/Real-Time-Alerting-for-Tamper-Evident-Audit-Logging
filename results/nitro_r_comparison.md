# Nitro vs Nitro-R Detection Comparison

## Batch Volume Reduction
| Log | Nitro (standard) | Nitro-R | Reduction |
|---|---|---|---|
| Normal baseline | 9,115 batches | 2,434 batches | 73% |
| Mass deletion | 1,916 batches | 274 batches | 86% |
| Credential + burst | 1,516 batches | 427 batches | 72% |

## Detection Results
| Scenario | Rule | Nitro alerts | Nitro-R alerts | Signal preserved? |
|---|---|---|---|---|
| Normal | All rules | 0 FP | 0 FP | ✅ |
| Mass deletion | R01_MASS_DELETION | 1 CRITICAL | 1 CRITICAL | ✅ Yes |
| Credential access | R02_CREDENTIAL_ACCESS | 8 HIGH | 8 HIGH | ✅ Yes |
| Execve burst | R03_EXECVE_BURST | 1 HIGH | 1 HIGH | ✅ Yes |

## Why Detection Is Preserved Despite Deduplication

R01 (mass deletion): Each unlink hits a different path (file_0 through
file_49). Nitro-R deduplicates per path+PID — unique targets mean
nothing is suppressed. All 50 unlinks pass through intact.

R02 (credential access): Stateless rule — each sudo invocation has a
different PID. No deduplication applies across processes.

R03 (execve burst): Each /bin/true spawns a new child process with a
unique PID. Nitro-R deduplicates per PID — 20 different PIDs = 
20 distinct events, none suppressed.

## Theoretical Grounding
Shin et al. (2021), Section 4.2 warns that message removal can destroy
distinguishability even when messages appear redundant. This empirical
test confirms that Nitro-R's per-path, per-PID deduplication preserves
detection for all three attack types tested. The attack signal in each
case exploits diversity (path, PID) that deduplication cannot collapse.
