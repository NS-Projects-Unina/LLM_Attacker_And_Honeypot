#!/bin/sh
set -e

echo "[router] Abilitazione IP forwarding..."
echo 1 > /proc/sys/net/ipv4/ip_forward

echo "[router] IP forwarding attivo: $(cat /proc/sys/net/ipv4/ip_forward)"
echo "[router] Route table corrente:"
ip route

# Rimane in vita
exec tail -f /dev/null