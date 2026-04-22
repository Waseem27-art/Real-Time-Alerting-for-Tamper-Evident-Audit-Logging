#!/bin/bash
# ============================================================
# NitroWatch Real Attack Data Collection — v2 (fixed)
# Usage: bash collect.sh <attack_type> <num_runs>
# ============================================================
set -uo pipefail

VICTIM_IP="192.168.122.221"
ATTACKER_IP="192.168.122.232"
VICTIM_USER="nitro"
ORCH_KEY="$HOME/.ssh/orchestration_key"
NITRO_DIR="/home/nitro/Nitro"
REMOTE_LOG_DIR="/home/nitro/attack_logs/runs"
COLLECTION_DIR="$HOME/nitrowatch_collection/collected"
ATTACKS_DIR="$HOME/nitrowatch_collection/attacks"

NITRO_PARAMS="--full-fixed-len 3000 --full-flex 8000 \
--flexsize 32 --ring-size 64 --total-max-flex 100 \
--commsize 64 --gap 1000000000 --sgap 200000000"

NITRO_LOAD_WAIT=70
GRACE_WAIT=130
FLUSH_WAIT=15
MIN_BATCHES=10

if [ $# -lt 2 ]; then
    echo "Usage: $0 <attack_type> <num_runs>"
    echo "Types: ssh_bruteforce credential_dump mass_delete"
    echo "       sensitive_enum reverse_shell nmap_recon kill_chain"
    exit 1
fi

ATTACK_TYPE=$1
NUM_RUNS=$2
OUTPUT_DIR="$COLLECTION_DIR/$ATTACK_TYPE"
mkdir -p "$OUTPUT_DIR"

vssh() {
    ssh -i "$ORCH_KEY" \
        -o StrictHostKeyChecking=no \
        -o ConnectTimeout=15 \
        -o BatchMode=yes \
        "${VICTIM_USER}@${VICTIM_IP}" "$@" 2>/dev/null
}

vscp() {
    scp -i "$ORCH_KEY" \
        -o StrictHostKeyChecking=no \
        -o ConnectTimeout=15 \
        -o BatchMode=yes \
        "$@" 2>/dev/null
}

stop_nitro() {
    # Send SIGINT 3 times then SIGKILL. Always succeed (|| true on everything).
    vssh "sudo pkill -SIGINT -f 'Nitro.py' 2>/dev/null || true; \
          sleep 2; \
          sudo pkill -SIGINT -f 'Nitro.py' 2>/dev/null || true; \
          sleep 2; \
          sudo pkill -SIGINT -f 'Nitro.py' 2>/dev/null || true; \
          sleep 2; \
          sudo pkill -9 -f 'Nitro.py' 2>/dev/null || true; \
          sudo pkill -9 python3 2>/dev/null || true; \
          sleep 2; \
          exit 0" || true
}

cleanup_remote_logs() {
    # Delete ALL logs in the remote dir plus any stray temp files.
    vssh "sudo rm -f ${REMOTE_LOG_DIR}/*.txt 2>/dev/null || true; \
          sudo rm -f /tmp/nitro_*.log 2>/dev/null || true; \
          exit 0" || true
}

verify_disk_ok() {
    # Abort if victim disk is > 80% full
    USED=$(vssh "df / --output=pcent | tail -1 | tr -d ' %'" || echo 0)
    if [ "${USED:-0}" -gt 80 ]; then
        echo "  ABORT: Victim disk ${USED}% full — stopping collection"
        return 1
    fi
    return 0
}

run_attack() {
    case $ATTACK_TYPE in
        ssh_bruteforce)
            bash "$ATTACKS_DIR/ssh_bruteforce.sh" "$VICTIM_IP" ;;
        credential_dump)
            bash "$ATTACKS_DIR/credential_dump.sh" "$VICTIM_IP" ;;
        mass_delete)
            bash "$ATTACKS_DIR/mass_delete.sh" "$VICTIM_IP" ;;
        sensitive_enum)
            bash "$ATTACKS_DIR/sensitive_enum.sh" "$VICTIM_IP" ;;
        reverse_shell)
            bash "$ATTACKS_DIR/reverse_shell.sh" "$VICTIM_IP" "$ATTACKER_IP" ;;
        nmap_recon)
            bash "$ATTACKS_DIR/nmap_recon.sh" "$VICTIM_IP" ;;
        kill_chain)
            bash "$ATTACKS_DIR/credential_dump.sh" "$VICTIM_IP"
            sleep 5
            bash "$ATTACKS_DIR/sensitive_enum.sh" "$VICTIM_IP"
            sleep 5
            bash "$ATTACKS_DIR/mass_delete.sh" "$VICTIM_IP" ;;
        *)
            echo "Unknown attack: $ATTACK_TYPE"; exit 1 ;;
    esac
}

needs_grace() {
    [[ "$ATTACK_TYPE" == "credential_dump" || \
       "$ATTACK_TYPE" == "ssh_bruteforce"  || \
       "$ATTACK_TYPE" == "kill_chain" ]]
}

# ── Pre-flight ────────────────────────────────────────────────
echo "============================================================"
echo " NitroWatch Collection v2"
echo " Attack  : $ATTACK_TYPE"
echo " Runs    : $NUM_RUNS"
echo " Victim  : $VICTIM_IP"
echo "============================================================"

if ! vssh "echo OK" | grep -q "OK"; then
    echo "ERROR: Cannot reach victim."
    exit 1
fi

echo "Initial cleanup on victim..."
stop_nitro
cleanup_remote_logs
vssh "mkdir -p $REMOTE_LOG_DIR" || true
echo "Starting in 3s..."
sleep 3

# ── Collection loop ───────────────────────────────────────────
SUCCESS=0; FAILED=0; SKIPPED=0

for i in $(seq 1 $NUM_RUNS); do
    echo ""
    echo "── Run $i / $NUM_RUNS ──────────────────────────────────────"

    LOCAL_LOG="$OUTPUT_DIR/run_${i}.txt"
    REMOTE_LOG="$REMOTE_LOG_DIR/${ATTACK_TYPE}_run${i}.txt"

    # Skip if already collected and valid
    if [ -f "$LOCAL_LOG" ]; then
        B=$(grep -c "LOG_MESSAGE" "$LOCAL_LOG" 2>/dev/null || echo 0)
        if [ "$B" -ge "$MIN_BATCHES" ]; then
            echo "  Already collected (${B} batches) — skip"
            SKIPPED=$((SKIPPED+1))
            continue
        fi
        rm -f "$LOCAL_LOG"
    fi

    # Check disk on victim before continuing
    if ! verify_disk_ok; then
        break
    fi

    # HARD CLEANUP — kill any lingering Nitro, remove all remote logs
    stop_nitro
    cleanup_remote_logs
    vssh "mkdir -p $REMOTE_LOG_DIR" || true

    # Start Nitro (detached via -f -n)
    echo "  Starting Nitro..."
    ssh -i "$ORCH_KEY" \
        -o StrictHostKeyChecking=no \
        -o ConnectTimeout=15 \
        -o BatchMode=yes \
        -f -n \
        "${VICTIM_USER}@${VICTIM_IP}" \
        "cd ${NITRO_DIR} && sudo /usr/bin/python3 /home/nitro/Nitro/Nitro.py ${NITRO_PARAMS} --output-file '${REMOTE_LOG}' > /tmp/nitro_out.log 2>&1"

    echo "  Waiting ${NITRO_LOAD_WAIT}s for eBPF..."
    sleep $NITRO_LOAD_WAIT

    # Verify Nitro is running
    if ! vssh "pgrep -f 'Nitro.py' > /dev/null"; then
        echo "  FAIL: Nitro not running after load wait"
        stop_nitro
        FAILED=$((FAILED+1))
        continue
    fi
    echo "  Nitro loaded"
    # Also verify there is ONLY ONE Nitro

    # Wait for grace period if needed
    if needs_grace; then
        echo "  Waiting ${GRACE_WAIT}s for R02 grace..."
        sleep $GRACE_WAIT
    fi

    # Run attack
    echo "  Running: $ATTACK_TYPE"
    run_attack
    echo "  Attack done"

    # Flush
    echo "  Flushing (${FLUSH_WAIT}s)..."
    sleep $FLUSH_WAIT

    # Stop Nitro (hard)
    stop_nitro
    sleep 3

    # Retrieve log
    vscp "${VICTIM_USER}@${VICTIM_IP}:${REMOTE_LOG}" "$LOCAL_LOG"

    if [ ! -f "$LOCAL_LOG" ]; then
        echo "  FAIL: Log not retrieved"
        FAILED=$((FAILED+1))
        continue
    fi

    # Verify log quality — size check + batch count
    SIZE_MB=$(du -m "$LOCAL_LOG" | cut -f1)
    B=$(grep -c "LOG_MESSAGE" "$LOCAL_LOG" 2>/dev/null || echo 0)

    if [ "$B" -lt "$MIN_BATCHES" ]; then
        echo "  FAIL: Only ${B} batches — discard"
        rm -f "$LOCAL_LOG"
        FAILED=$((FAILED+1))
        continue
    fi

    # Sanity — if a single file is > 100MB, something is wrong
    if [ "${SIZE_MB:-0}" -gt 100 ]; then
        echo "  WARN: Log is ${SIZE_MB}MB (too large — likely multiple Nitro instances)"
        echo "  Discarding and stopping to investigate"
        rm -f "$LOCAL_LOG"
        FAILED=$((FAILED+1))
        break
    fi

    echo "  SUCCESS: ${B} batches, ${SIZE_MB}MB → run_${i}.txt"
    SUCCESS=$((SUCCESS+1))

    # Delete remote log immediately to save victim disk
    cleanup_remote_logs

    if [ $((i % 10)) -eq 0 ]; then
        echo "  Progress: $SUCCESS ok  $FAILED fail  $SKIPPED skip"
    fi

    sleep 2
done

# Final cleanup
stop_nitro
cleanup_remote_logs

echo ""
echo "============================================================"
echo " DONE: $ATTACK_TYPE"
echo " Succeeded : $SUCCESS"
echo " Failed    : $FAILED"
echo " Skipped   : $SKIPPED"
echo " Files     : $(ls $OUTPUT_DIR/run_*.txt 2>/dev/null | wc -l)"
echo "============================================================"
