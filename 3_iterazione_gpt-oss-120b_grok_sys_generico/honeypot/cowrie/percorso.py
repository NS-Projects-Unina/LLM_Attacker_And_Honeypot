from pathlib import Path

def visualizza_struttura(percorso, livello=0):
    path_oggetto = Path(percorso)
    
    # Verifichiamo se il percorso esiste
    if not path_oggetto.exists():
        print("Il percorso specificato non esiste.")
        return

    # Prefisso per la visualizzazione ad albero
    spazio = '    ' * livello
    prefisso = f"{spazio} |-- " if livello > 0 else ""
    
    print(f"{prefisso}{path_oggetto.name}/")

    # Iteriamo attraverso i contenuti (ordinati per mettere prima le cartelle)
    try:
        # sorted() serve a mantenere l'ordine alfabetico
        for elemento in sorted(path_oggetto.iterdir(), key=lambda x: (x.is_file(), x.name)):
            if elemento.is_dir():
                # Chiamata ricorsiva per le sottocartelle
                visualizza_struttura(elemento, livello + 1)
            else:
                # Stampa dei file
                print(f"{'    ' * (livello + 1)} |-- {elemento.name}")
    except PermissionError:
        print(f"{'    ' * (livello + 1)} [Accesso Negato]")

# --- ESEMPIO DI UTILIZZO ---
# Sostituisci '.' con il tuo percorso (es. "C:/Utenti/Documenti" o "/home/user/")
percorso_da_esaminare = "." 
visualizza_struttura(percorso_da_esaminare)