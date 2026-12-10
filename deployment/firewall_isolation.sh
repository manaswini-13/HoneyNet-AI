#!/usr/bin/env bash
set -euo pipefail

# Example firewall isolation policy for decoy host (adjust interface/subnet as needed)
echo "[Isolation] Enforcing loopback and established-only outbound rules..."
sudo iptables -P OUTPUT DROP || true
sudo iptables -A OUTPUT -o lo -j ACCEPT || true
sudo iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT || true
echo "[Isolation] Outbound new connections blocked."
