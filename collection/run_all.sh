#!/bin/bash
TYPES=("mass_delete" "credential_dump" "ssh_bruteforce" "sensitive_enum" "reverse_shell" "nmap_recon" "kill_chain")
RUNS=100

for type in "${TYPES[@]}"; do
    echo "================================================"
    echo "Starting: $type — $(date)"
    echo "================================================"
    bash ~/nitrowatch_collection/collect.sh "$type" $RUNS \
        2>&1 | tee /mnt/host_storage/logs/${type}.log
    echo "Finished: $type — $(date)"
    sleep 30
done

echo ""
echo "=== ALL COLLECTION COMPLETE — $(date) ==="
for type in "${TYPES[@]}"; do
    DIR=/mnt/host_storage/collected/$type
    COUNT=$(ls $DIR/run_*.txt 2>/dev/null | wc -l)
    echo "  $type: $COUNT / $RUNS runs"
done
