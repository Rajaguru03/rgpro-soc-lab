#!/usr/bin/env bash
# Lightweight install: Wazuh manager ONLY (no indexer/dashboard).
# The indexer (OpenSearch/Java) is too heavy for an emulated VM on an
# 8GB host Mac and caused kernel lockups. The manager itself is a C-based
# daemon and is much lighter — we view alerts via alerts.json instead of
# a web dashboard.
set -euo pipefail

echo "Updating system..."
sudo apt-get update -y

echo "Adding Wazuh GPG key and repository (safe to re-run)..."
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
sudo chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update -y

echo "Installing Wazuh manager (manager only, no indexer/dashboard)..."
sudo apt-get install -y wazuh-manager

echo "Disabling vulnerability detection + indexer connector (no indexer here)..."
# In Wazuh 4.8+ the vulnerability detector downloads/unpacks a ~12GB CVE
# feed into /var/ossec/tmp and /var/ossec/queue/vd, and its results only go
# to the indexer, which we don't run. Left on, it filled the 17GB root disk.
sudo sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/s|<enabled>yes</enabled>|<enabled>no</enabled>|' /var/ossec/etc/ossec.conf
sudo sed -i '/<indexer>/,/<\/indexer>/s|<enabled>yes</enabled>|<enabled>no</enabled>|' /var/ossec/etc/ossec.conf

echo "Adding systemd start timeout override (slow under emulation)..."
sudo mkdir -p /etc/systemd/system/wazuh-manager.service.d
printf '[Service]\nTimeoutStartSec=300\n' | sudo tee /etc/systemd/system/wazuh-manager.service.d/override.conf

echo "Enabling and starting Wazuh manager..."
sudo systemctl daemon-reload
sudo systemctl enable wazuh-manager
sudo systemctl start wazuh-manager

echo ""
echo "Done. Checking status:"
sudo systemctl status wazuh-manager --no-pager

echo ""
echo "Alerts will appear at: /var/ossec/logs/alerts/alerts.json"
echo "Tail them live with: sudo tail -f /var/ossec/logs/alerts/alerts.json"
