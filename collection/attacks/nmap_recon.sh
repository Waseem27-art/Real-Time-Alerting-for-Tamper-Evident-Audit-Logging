#!/bin/bash
VICTIM_IP=$1
nmap -sV --open \
    -p 22,21,80,443 \
    $VICTIM_IP \
    -oN /dev/null 2>/dev/null || true
exit 0
