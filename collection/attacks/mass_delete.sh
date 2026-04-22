#!/bin/bash
VICTIM_IP=$1
sshpass -p 'Password123!' ssh \
    -o StrictHostKeyChecking=no \
    -o ConnectTimeout=10 \
    victim_test@$VICTIM_IP \
    'python3 -c "
import os, pathlib
pathlib.Path(\"/home/victim_test/staged\").mkdir(exist_ok=True)
for i in range(50):
    open(f\"/home/victim_test/staged/file_{i}\", \"w\").close()
for i in range(50):
    os.unlink(f\"/home/victim_test/staged/file_{i}\")
print(\"done\")
"' 2>/dev/null || true
exit 0
