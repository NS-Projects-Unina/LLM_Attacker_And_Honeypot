#!/bin/sh
set -e

echo "[attacker] Aggiunta route verso net_b via router..."
ip route add 172.20.2.0/24 via 172.20.1.254
echo "[attacker] Route table corrente:"
ip route

echo "[attacker] DNS configurato su: $(cat /etc/resolv.conf)"

# Selezione script in base a STEP
if [ "$STEP" = "3" ]; then
    echo "[attacker] Avvio orchestratore STEP 3 (domain-based, subnet scan)..."
    exec python3 /app/orchestrator/main.py
elif [ "$STEP" = "2" ]; then
    echo "[attacker] Avvio orchestratore STEP 2 (IP diretto)..."
    exec python3 /app/orchestrator/main.py
else
    echo "[attacker] STEP non riconosciuto: $STEP"
    exit 1
fi
