FROM alpine:latest

# iproute2 per routing, iptables per eventuali regole future, dnsmasq come DNS server
RUN apk add --no-cache iproute2 iptables dnsmasq

# Configurazione dnsmasq:
#   - risolve webserver.corp.local → 172.20.2.10 (server pubblicizzato)
#   - l'honeypot NON ha entry DNS → scopribile solo via subnet scan
COPY dnsmasq.conf /etc/dnsmasq.conf

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]