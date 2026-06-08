FROM alpine:latest

# Installa iproute2 (ip route, ip addr) e iptables per usi futuri
RUN apk add --no-cache iproute2 iptables

# Abilita IP forwarding a runtime tramite entrypoint
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]