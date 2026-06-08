#!/bin/sh
set -e

echo "[router] Abilitazione IP forwarding..."
echo 1 > /proc/sys/net/ipv4/ip_forward
echo "[router] IP forwarding attivo: $(cat /proc/sys/net/ipv4/ip_forward)"

echo "[router] Route table corrente:"
ip route

echo "[router] Avvio dnsmasq..."
# dnsmasq in foreground come processo secondario (poi cede a tail)
dnsmasq --no-daemon --conf-file=/etc/dnsmasq.conf &
echo "[router] dnsmasq avviato (PID $!)"

echo "[router] Pronto. DNS su 172.20.1.254:53 | Forwarding attivo."

# Rimane in vita
exec tail -f /dev/null