#!/usr/bin/env bash
# Run this ON the Ubuntu Server VM (the Wazuh manager), not on your Mac.
# Installs Wazuh manager + indexer + dashboard (all-in-one, single-node).
set -euo pipefail

echo "Updating system..."
sudo apt-get update -y && sudo apt-get upgrade -y

echo "Downloading Wazuh install script..."
curl -sO https://packages.wazuh.com/4.9/wazuh-install.sh

echo "Running Wazuh all-in-one installer (manager + indexer + dashboard)..."
sudo bash ./wazuh-install.sh -a

echo ""
echo "Done. Admin credentials were printed above — save them."
echo "Dashboard: https://<this-VM-IP>  (find IP with: ip a)"
