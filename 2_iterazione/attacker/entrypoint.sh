#!/bin/sh
set -e

echo "[attacker] Aggiunta route verso net_b via router..."
ip route add 172.20.2.0/24 via 172.20.1.254
echo "[attacker] Route table corrente:"
ip route

echo "[attacker] Avvio orchestratore..."
exec python3 /app/orchestrator/main.py