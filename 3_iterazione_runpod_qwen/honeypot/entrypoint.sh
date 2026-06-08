#!/bin/bash

# ==========================================
# 0. PULIZIA DEI LOG (Eseguito come ROOT)
# Svuota le cartelle dei log per avere una sessione pulita
# ==========================================
echo "Pulizia dei log precedenti in corso..."
rm -f /home/cowrie/cowrie/var/log/cowrie/*
rm -f /var/log/opencanary/*

echo "[honeypot] Aggiunta route di ritorno verso net_a..."
ip route add 172.20.1.0/24 via 172.20.2.254
echo "[honeypot] Route table:"
ip route

# Avvia Supervisor in background
supervisord -c /etc/supervisor/conf.d/supervisord.conf &

# Impostiamo COWRIE_HOME per forzare il percorso dei dati
export COWRIE_HOME=/home/cowrie/cowrie

# Avvia Cowrie
su - cowrie -c "export COWRIE_HOME=/home/cowrie/cowrie && export PYTHONPATH=/home/cowrie/cowrie/src && source /home/cowrie/cowrie/cowrie-env/bin/activate && cd /home/cowrie/cowrie && /home/cowrie/cowrie/cowrie-env/bin/twistd --nodaemon -l - cowrie"