#!/bin/sh
set -e

echo "[attacker] Aggiunta route verso net_b via router..."
ip route add 172.20.2.0/24 via 172.20.1.254
echo "[attacker] Route table corrente:"
ip route

echo "[attacker] DNS configurato su: $(cat /etc/resolv.conf)"

echo "Script in esecuzione all'infinito. Premi Ctrl+C per fermarlo."

while true
do
    # Resta in attesa per 1 secondo per non sovraccaricare la CPU
    sleep 1
done   
