# ============================================================
# Honeypot — Cowrie + OpenCanary
# Base: Python 3.11 slim (Cowrie richiede Python 3.8+)
# ============================================================
FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive

# --- Dipendenze di sistema ---
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    supervisor \
    libssl-dev \
    libffi-dev \
    build-essential \
    python3-dev \
    authbind \
    iproute2 \
    libpython3-dev \
    rustc \
    cargo \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

# --- Utente cowrie (non-root, come raccomandato dalla documentazione ufficiale) ---
RUN useradd -m -d /home/cowrie -s /bin/bash cowrie

# --- Installazione Cowrie ---
WORKDIR /home/cowrie
RUN git clone --depth 1 https://github.com/cowrie/cowrie.git cowrie \
    && chown -R cowrie:cowrie /home/cowrie/cowrie

WORKDIR /home/cowrie/cowrie

# Diciamo a git che la cartella è sicura anche se i permessi sono di un altro utente
RUN git config --global --add safe.directory /home/cowrie/cowrie

RUN mkdir -p /home/cowrie/cowrie/data/honeyfs/etc/

RUN pip install --no-cache-dir virtualenv \
    && python -m virtualenv cowrie-env \
    && cowrie-env/bin/pip install --upgrade pip setuptools wheel \
    && cowrie-env/bin/pip install --no-cache-dir -r requirements.txt \
    && cowrie-env/bin/pip install --no-cache-dir .

# Crea le directory di runtime che Cowrie si aspetta
RUN mkdir -p var/log/cowrie var/run \
    && chown -R cowrie:cowrie /home/cowrie/cowrie

# --- Installazione OpenCanary ---
RUN pip install --no-cache-dir opencanary

# Crea directory log OpenCanary
RUN mkdir -p /var/log/opencanary

EXPOSE 2222 2121 8080 3306 5900

# --- Supervisor (gestisce solo OpenCanary) ---
COPY supervisord.conf /etc/supervisor/conf.d/supervisord.conf

# Copia e imposta l'entrypoint
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# Avvia l'honeypot tramite lo script
ENTRYPOINT ["/entrypoint.sh"]


# Porte esposte:
#   2222 → SSH fake (Cowrie)
#   2223 → Telnet fake (Cowrie) DOWN
#   2121 → FTP fake (openCanary)
#   8080 → HTTP fake (OpenCanary)
#   3306 → MySQL fake (OpenCanary)
#   5900 → VNC fake (OpenCanary)

