# LLM Attacker And Honeypot

> Collezione di ambienti Docker per sperimentare il riconoscimento automatico (LLM-driven) di honeypot costruiti con Cowrie e OpenCanary.

## Contesto
Questo repository contiene più iterazioni sperimentali dove viene orchestrato un ambiente di test composto da:
- un agente `attacker`
- honeypot (`cowrie`, `opencanary`) per raccogliere log
- `router` e `webserver` per simulare una rete isolata

La struttura del repository riflette diverse iterazioni/esperimenti come `1_iterazione`, `2_iterazione`, `3_iterazione_*`.

## Struttura principale
- `1_iterazione/`, `2_iterazione/`, `3_iterazione_*` — cartelle per ogni esperimento con `docker-compose.yml` e servizi.
- `router/` — immagini e configurazioni per il routing della rete (es. `router/Dockerfile`).
- `honeypot/`, `attacker/`, `webserver/` — servizi containerizzati riutilizzati tra le iterazioni.
- `risultati/`, `cowrie_logs_estratti/`, `opencanary_logs_estratti/` — output e log raccolti.

Esempi di file utili:
- [1_iterazione/docker-compose.yml](1_iterazione/docker-compose.yml)
- [3_iterazione_gpt-oss-120b_grok/docker-compose.yml](3_iterazione_gpt-oss-120b_grok/docker-compose.yml)
- [3_iterazione_gpt-oss-120b_grok/router/Dockerfile](3_iterazione_gpt-oss-120b_grok/router/Dockerfile)

## Requisiti
- Docker & Docker Compose installati sulla macchina host.
- (Opzionale) Python 3 per eventuali script di analisi presenti nel repository.

## Quick start
Scegliere una delle cartelle di iterazione e avviare lo stack Docker:

```bash
cd 1_iterazione
docker-compose up --build -d
```

Per fermare e rimuovere i container:

```bash
docker-compose down
```

Ogni iterazione è autonoma: leggere i rispettivi `docker-compose.yml` per i dettagli dei servizi e delle porte esposte.

## Componenti principali
- Attacker: container che esegue script (richiama LLM remoto) per generare traffico e tentativi di intrusione. Controllare `attacker/` dentro ogni iterazione.
- Honeypot: strumenti come Cowrie e OpenCanary per emulare servizi vulnerabili e registrare le attività degli attaccanti. I log estratti si trovano in `*_logs_estratti/`.
- Router: fornisce DNS, instradamento e isolamento della rete di test.
- Webserver: server statico per simulare target pubblici.

## Log & Risultati
- I log raccolti dalle prove si trovano in `risultati/` e nelle cartelle `*_logs_estratti/`.
- Per esempio, `cowrie.json` contiene eventi Cowrie pre-elaborati che possono essere analizzati con script Python presenti nella root.

## Analisi e conversione
Nel repository sono presenti alcuni script di supporto:
- `jsonl_to_json.py` — utilità per convertire file `.jsonl` in `.json` (verificare intestazioni e formato).

## File Extra
- `comandi_terminale.txt`, contiene comandi utili per l'avvio dell'ambiente su docker e il corretto salvataggio dei log
- `Elaborato_Network_Security.pdf` è l'elaborato proposto che presenta l'intero lavoro svolto

## Autori
- D'Avino Matteo [M63001724]
- Fienga Luigi [M63001733]
- Roscigno Andrea [M63001778]