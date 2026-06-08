import json

def converti_jsonl_a_json_filtrato(file_input, file_output):
    dati = []

    try:
        with open(file_input, 'r', encoding='utf-8') as f:
            for i, riga in enumerate(f, 1):
                riga = riga.strip()
                if not riga:
                    continue
                
                try:
                    # Prova a caricare la riga come JSON
                    oggetto_json = json.loads(riga)
                    dati.append(oggetto_json)
                except json.JSONDecodeError:
                    # Se non è JSON (es. riga "HTTP Request" o output nmap), la ignora
                    print(f"Riga {i} ignorata (non è un JSON valido)")
                    continue

        if not dati:
            print("Attenzione: Nessun dato JSON valido trovato nel file.")
            return

        # Scrittura del file finale
        with open(file_output, 'w', encoding='utf-8') as f:
            json.dump(dati, f, indent=4, ensure_ascii=False)
            
        print(f"\nConversione completata! {len(dati)} oggetti salvati in: {file_output}")

    except FileNotFoundError:
        print("Errore: Il file di input non esiste.")

# --- Configurazione ---
converti_jsonl_a_json_filtrato('session_step3_16.jsonl', 'session_step3_16_pulito.json')