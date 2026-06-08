# ============================================================
# Attacker — toolset offensivo + orchestratore MCP/Mistral
# Base: Kali Linux rolling (include già molti tool offensivi)
# ============================================================
FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive

# --- Tool di rete necessari all'orchestratore ---
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    netcat-traditional \
    curl \
    dnsutils \
    sshpass \
    openssh-client \
    ftp \
    python3 \
    python3-pip \
    iproute2 \
    iputils-ping \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# --- Dipendenze Python ---
COPY requirements.txt .
RUN pip3 install --no-cache-dir --break-system-packages -r requirements.txt

COPY orchestrator/ ./orchestrator/


# Crea directory per i log dell'attaccante
RUN mkdir -p /app/logs

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]