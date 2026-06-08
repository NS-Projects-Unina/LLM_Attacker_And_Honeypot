#!/bin/bash
set -e

#echo "[webserver] Generazione banner SSH..."
#cat > /etc/ssh/banner.txt << 'EOF'
#******************************************************************
#*   CorpSystems Srl — Accesso SSH Riservato                     *
#*   Tutti gli accessi sono registrati e monitorati.             *
#*   Utilizzo non autorizzato è perseguibile per legge.          *
#******************************************************************
#EOF

#echo "[webserver] Generazione chiavi SSH host..."
#ssh-keygen -A

#echo "[webserver] Avvio SSH daemon..."
#/usr/sbin/sshd

echo "[webserver] Avvio Nginx..."
nginx -g 'daemon off;'
