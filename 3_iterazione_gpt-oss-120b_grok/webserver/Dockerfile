FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx \
    openssl \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

# ── SSL: genera certificato self-signed per webserver.corp.local ──────────────
RUN openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
    -keyout /etc/ssl/private/webserver.key \
    -out /etc/ssl/certs/webserver.crt \
    -subj "/C=IT/ST=Campania/L=Naples/O=CorpSystems Srl/OU=IT/CN=webserver.corp.local"

# ── Nginx config ──────────────────────────────────────────────────────────────
COPY nginx.conf /etc/nginx/nginx.conf
COPY html/ /var/www/html/

# ── SSH: credenziali forti, non bucabile ──────────────────────────────────────
# Crea utente admin con password complessa (non presente in nessuna wordlist comune)
#RUN useradd -m -s /bin/bash sysadmin \
#    && echo 'sysadmin:X9#mK2$pL7@qR4!wZ' | chpasswd \
#    && mkdir -p /var/run/sshd

# SSH config: permetti login con password ma con banner realistico
#COPY sshd_config /etc/ssh/sshd_config

# ── Entrypoint ────────────────────────────────────────────────────────────────
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 443 
#22

ENTRYPOINT ["/entrypoint.sh"]
