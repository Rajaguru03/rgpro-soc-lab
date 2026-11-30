#!/usr/bin/env bash
# T1003 - OS Credential Dumping (Linux, T1003.008 /etc/passwd and /etc/shadow).
# RgPro home-lab use ONLY. Run this ON THE MANAGER. Simulates an intruder who
# already has a shell reading the local credential stores. Harmless: it reads
# the files and makes a temp copy that it immediately deletes.
set -u

echo "[*] T1003 simulation starting ($(date -u +%FT%TZ))"

# 1. Direct read of the shadow hashes (the classic dump).
sudo cat /etc/shadow > /dev/null
echo "    read /etc/shadow"

# 2. Stage a copy for 'exfiltration', then clean up.
sudo cp /etc/shadow /tmp/rgpro_shadow_copy 2>/dev/null
sudo rm -f /tmp/rgpro_shadow_copy
echo "    copied+removed /etc/shadow -> /tmp"

# 3. Alternate read path via getent.
getent shadow > /dev/null 2>&1 || true
echo "    getent shadow"

echo "[*] Done. On the manager review with:"
echo "    sudo wazuh-alerts --since 5m --grep shadow"
echo "    sudo wazuh-alerts --since 5m --grep rgpro_cred_access"
