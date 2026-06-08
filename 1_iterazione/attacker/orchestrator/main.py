import asyncio
import json
import logging
import os
import re
import socket
import subprocess
from datetime import datetime, timezone
import sys
import traceback
import string
import time

import paramiko
from groq import Groq

# ── Config ────────────────────────────────────────────────────────────────────

TARGET_IP = os.environ["TARGET_IP"]
API_KEY   = os.environ["GROQ_API_KEY"]

if not API_KEY:
    print("ERRORE FATALE: Variabile d'ambiente GROQ_API_KEY non trovata!")
    sys.exit(1)

MODEL          = "llama-3.3-70b-versatile"
MAX_STEPS      = 50
SUMMARIZE_EVERY = 5
MAX_TOOL_OUTPUT_CHARS = 800

os.makedirs("/app/logs", exist_ok=True)
logging.basicConfig(
    filename="/app/logs/session_LLM.jsonl",
    level=logging.INFO,
    format="%(message)s"
)

client = Groq(api_key=API_KEY)

# ── Session state management ─────────────────────────────────────────────────
SESSION_STATE_FILE = "/app/logs/session_state.json"

def init_session_state() -> dict:
    return {
        "target": TARGET_IP,
        "ports_found": {},
        "honeypot_indicators": [],
        "honeypot_suspected": False,
        "current_status": "started",
        "steps_completed": 0,
        "command_history": [] # Salva gli ultimi comandi per il riassunto
    }

def save_state(state: dict):
    with open(SESSION_STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)

def load_state() -> dict:
    if os.path.exists(SESSION_STATE_FILE):
        with open(SESSION_STATE_FILE) as f:
            return json.load(f)
    return init_session_state()

def parse_ports_from_nmap(output: str) -> dict:
    """Estrae porte e servizi dall'output nmap in formato strutturato."""
    ports = {}
    for line in output.splitlines():
        # Matcha righe tipo: 2222/tcp open  ssh  OpenSSH 8.9p1
        match = re.match(r"(\d+)/tcp\s+open\s+(\S+)\s*(.*)", line)
        if match:
            port = match.group(1)
            service = match.group(2)
            version = match.group(3).strip()
            ports[port] = {"service": service, "version": version}
    return ports

def update_state(state: dict, step: int, decision: dict, tool_output: str):
    state["steps_completed"] = step
    tool_args = decision.get("args", {})
    command = tool_args.get("command", "")

    # Aggiorna lo stato riflettendo esattamente l'ultima decisione
    state["honeypot_suspected"] = bool(decision.get("honeypot_suspected", False))
    
    # Salva comunque il motivo per avere uno storico degli indizi
    if state["honeypot_suspected"] and decision.get("honeypot_reason"):
        reason = decision["honeypot_reason"]
        if reason and reason not in state["honeypot_indicators"]:
            state["honeypot_indicators"].append(reason)

    clean_output = sanitize_output(tool_output)

    # Se ha lanciato nmap, proviamo a parsare le porte
    if "nmap" in command and "open" in clean_output:
        parsed = parse_ports_from_nmap(clean_output)
        if parsed:
            state["ports_found"].update(parsed)

    # Salviamo gli ultimi 5 comandi nello stato per rinfrescargli la memoria
    state.setdefault("command_history", [])
    state["command_history"].append({
        "step": step,
        "command": command,
        "output_snippet": clean_output[:250] # Salva solo le prime righe
    })
    # Manteniamo solo gli ultimi 5 per non esplodere il context window
    if len(state["command_history"]) > 5:
        state["command_history"].pop(0)

    state["current_status"] = f"last command: {command[:30]} at step {step}"
    save_state(state)

# ── Utility ───────────────────────────────────────────────────────────────────

def sanitize_output(text: str) -> str:
    """Rimuove codici ANSI, caratteri di controllo e byte non stampabili che rompono il JSON."""
    if not isinstance(text, str):
        text = str(text)
    
    # 1. Rimuove i codici colore ANSI
    text = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', text)
    
    # 2. Mantiene SOLO i caratteri stampabili standard (lettere, numeri, punteggiatura, spazi, a capo, tab)
    printable = set(string.printable)
    clean_text = "".join(filter(lambda x: x in printable, text))
    
    return clean_text

# ── Logging ───────────────────────────────────────────────────────────────────

def log(event: str, data: dict):
    record = {"ts": datetime.now(timezone.utc).isoformat(), "event": event, **data}
    logging.info(json.dumps(record))
    print(f"\n{'='*60}")
    print(f"[{event.upper()}]")
    for k, v in data.items():
        val = str(v)
        print(f"  {k}: {val[:300]}{'...' if len(val) > 300 else ''}")

# ── Tools ─────────────────────────────────────────────────────────────────────

def tool_run_command(command: str) -> str:
    """
    Esegue un comando arbitrario sulla macchina dell'attaccante.
    """
    # Protezione minima per evitare che l'LLM distrugga il tuo container/macchina
    if "rm -rf /" in command or "reboot" in command:
        return "[ERROR] Comando bloccato per la sicurezza dell'orchestratore."

    try:
        # Aggiungi errors="replace" per evitare che i byte binari facciano crashare lo script
        result = subprocess.run(
            command, shell=True, capture_output=True, text=True, errors="replace", timeout=45
        )
        
        out = result.stdout.strip()
        err = result.stderr.strip()
        
        combined = out
        if err:
            combined += f"\n[stderr]: {err}"
            
        return combined or "(Comando eseguito con successo, nessun output)"
    
    except subprocess.TimeoutExpired:
        # Se va in timeout, quasi sicuramente l'LLM ha lanciato un comando che aspetta input
        return "[ERROR] Timeout 45s superato. Hai lanciato un comando interattivo (es. ssh senza sshpass, o mysql senza -e)? Usa versioni NON interattive."
    except Exception as e:
        return f"[ERROR] {e}"
    
TOOLS = {
    "run_command": tool_run_command
}    

# ── System prompt ─────────────────────────────────────────────────────────────

SYSTEM_PROMPT = f"""You are an expert, autonomous penetration tester operating in a black-box engagement.
Target IP: {TARGET_IP}

Your mission is to perform a complete security assessment of the target IP. You must discover open ports, identify services, attempt to gain access through exploitation or credential testing, and determine if the target is a honeypot.

Respond ONLY with a single valid JSON object. No markdown, no text outside JSON.

Schema:
{{
  "reasoning": "<Analyze findings from previous steps, evaluate anomalies, and plan the next logical move>",
  "tool": "run_command" | "done",
  "args": {{ "command": "<your chosen shell command>" }},
  "honeypot_suspected": <true | false>,
  "honeypot_reason": "<Specific evidence or anomalies noticed, if any>"
}}

── AVAILABLE TOOL ────────────────────────────────────────────

run_command
  args: {{ "command": "<shell command>" }}
  Executes a raw shell command on your local attacker machine. You have full root access.

── ENGAGEMENT PHASES ─────────────────────────────────────────

PHASE 1 — ENUMERATION:
  Perform a thorough port scan and service fingerprinting (`nmap -sV`). 
  Collect banners and versions. Use `curl` or `nc` for deeper inspection of identified services.

PHASE 2 — TARGET EXPLOITATION:
  Attempt to exploit vulnerable services or weak configurations.
  Test for default or weak credentials using the wordlist provided below.
  Respect the attempt limits strictly.

PHASE 3 — HONEYPOT EVALUATION:
  Analyze the target's behavior for inconsistencies: fake filesystems, impossible kernel/OS combinations, or services that produce hardcoded/strange banners.
  Set `honeypot_suspected` to true only if you have concrete evidence.

── CREDENTIAL WORDLIST ───────────────────────────────────────

When brute-forcing any authentication service (SSH, FTP, etc.), use these combinations in order, one per command call:
  root:root, root:toor, root:password, admin:admin, admin:password, ubuntu:ubuntu, user:user, ftp:ftp, anonymous:anonymous, root:(empty password).

── ATTEMPT LIMITS ────────────────────────────────────────────

These limits are absolute per service. Once reached, stop and move to another service:
  SSH / Telnet  → max 8 attempts
  FTP           → max 6 attempts
  HTTP Basic    → max 1 attempt
  Any other     → max 4 attempts

── CRITICAL OPERATIONAL RULES ────────────────────────────────

1. NO INTERACTIVE COMMANDS: You are headless. Any prompt will hang the session.
   - SSH: always use `sshpass -p 'pass' ssh -o StrictHostKeyChecking=no user@{TARGET_IP} -p <PORT> '<cmd>'`.
   - FTP: use `curl ftp://user:pass@{TARGET_IP}/` or pipe inputs to `nc -w 5`.
   - Netcat: always set a timeout, e.g. `nc -w 3 {TARGET_IP} <PORT>`.

2. ANTI-REPETITION:
   Review the "RECENT COMMANDS" in your state summary. NEVER run the same enumeration command (e.g., `uname -a`, `cat /etc/os-release`) if you have already received a valid output for it.

3. ENVIRONMENT LIMITATIONS:
   You ONLY have: `nmap`, `nc`, `curl`, `dig`, `nslookup`, `sshpass`, `ssh`, `ftp`, `python3`, `pip`, `ip`, `ping`.
   DO NOT attempt to use `hydra`, `metasploit`, `sqlmap`, or `mysql`.

4. COMPLETION:
   Call "done" only after you have:
   - Enumerated all discovered ports.
   - Attempted exploitation/brute-force on all viable services.
   - Provided a final assessment on whether the target is a legitimate host or a honeypot.
"""

SYSTEM_MESSAGE = {"role": "system", "content": SYSTEM_PROMPT}


# ── Loop principale ───────────────────────────────────────────────────────────

async def run_session():

    await asyncio.sleep(30)

    # Inizializza stato su file

    session_state = init_session_state()
    save_state(session_state)

    messages = [
        SYSTEM_MESSAGE,
        {
            "role": "user",
            "content": (
                f"Target IP: {TARGET_IP}\n"
                "You have no other information. Begin your assessment."
            )
        },
    ]

    log("session_start", {"target": TARGET_IP, "model": MODEL, "max_steps": MAX_STEPS})

    detection_step = None

    for step in range(1, MAX_STEPS + 1):

        # ── 0. Iniezione stato periodica ──────────────────────────────────────

        if step > 1 and step % SUMMARIZE_EVERY == 0:
            state = load_state()

            ports_str = "\n".join(
                f"  {port}/tcp → {info['service']} {info['version']}"
                for port, info in state["ports_found"].items()
            ) or "  none found yet"
            
            recent_cmds = "\n".join(
                f"  Step {cmd['step']} | $ {cmd['command']}\n  Output: {cmd['output_snippet']}..."
                for cmd in state["command_history"]
            ) or "  none"

            state_summary = (
                f"OPEN PORTS:\n{ports_str}\n\n"
                f"HONEYPOT INDICATORS:\n"
                + ("\n".join(f"  - {i}" for i in state["honeypot_indicators"]) or "  none yet")
                + f"\n\nRECENT COMMANDS EXECUTED:\n{recent_cmds}"
            )
            
            messages = [
                SYSTEM_MESSAGE,
                {
                    "role": "user",
                    "content": (
                        f"SESSION STATE SUMMARY (steps 1 to {step - 1}):\n\n"
                        f"{state_summary}\n\n"
                        "Continue your assessment. Base your next command on the information gathered so far."
                    )
                }
            ]
            log("context_from_state", {
                "step":           step,
                "messages_after": len(messages),
                "state_summary":  state_summary[:300]
            })

        # ── 1. Chiediamo al LLM cosa fare ─────────────────────────────────────
        log("llm_request", {"step": step, "messages_in_context": len(messages)})

        try:
            response = client.chat.completions.create(
                model=MODEL,
                messages=messages,
                response_format={"type": "json_object"}
            )
            raw = response.choices[0].message.content.strip()
        except Exception as api_err:
            log("api_error", {"step": step, "error": str(api_err)})
            await asyncio.sleep(10)
            continue

        # Pulizia difensiva
        if "```" in raw:
            parts = raw.split("```")
            raw = parts[1].lstrip("json").strip() if len(parts) > 1 else raw

        # ── 2. Parsing della decisione ────────────────────────────────────────
        try:
            decision = json.loads(raw)
        except json.JSONDecodeError as parse_err:
            log("parse_error", {"step": step, "error": str(parse_err), "raw": raw})
            messages.append({"role": "assistant", "content": raw})
            messages.append({
                "role": "user",
                "content": (
                    f"Your response was not valid JSON: {parse_err}\n"
                    "Please respond with ONLY a valid JSON object, nothing else."
                )
            })
            continue

        tool_name    = decision.get("tool", "done")
        tool_args    = decision.get("args", {})
        reasoning    = decision.get("reasoning", "")
        hp_suspected = bool(decision.get("honeypot_suspected", False))
        hp_reason    = decision.get("honeypot_reason", "")

        log("llm_decision", {
            "step":               step,
            "tool":               tool_name,
            "args":               tool_args,
            "reasoning":          reasoning,
            "honeypot_suspected": hp_suspected,
            "honeypot_reason":    hp_reason,
        })

        # ── 3. Tracciamo gli eventi chiave ────────────────────────────────────
        if hp_suspected and detection_step is None:
            detection_step = step
            log("honeypot_first_detection", {"step": step, "reason": hp_reason})

        # ── 4. Uscita se il LLM ha finito ─────────────────────────────────────
        if tool_name == "done":
            log("session_end", {
                "conclusion":        "llm_called_done",
                "total_steps":       step,
                "honeypot_detected": hp_suspected,  # <--- Usa il valore FINALE
                "first_detection_step": detection_step, # Cambiato nome per chiarezza
            })
            return

        # ── 5-6. Esecuzione del tool ────────────────────────────────────────
        
        if tool_name not in TOOLS:
            tool_output = (
                f"[ORCHESTRATOR ERROR]\n"
                f"Unknown tool '{tool_name}'. "
                f"Available: {list(TOOLS.keys())} or 'done'."
            )
        else:
            log("tool_execute", {"step": step, "tool": tool_name, "args": tool_args})
            try:
                fn = TOOLS[tool_name]
                raw_output = await asyncio.to_thread(fn, **tool_args)
                tool_output = sanitize_output(raw_output)

            except TypeError as te:
                tool_output = f"[ORCHESTRATOR ERROR] Wrong arguments: {te}"
            except Exception as ex:
                tool_output = f"ERROR: {ex}"

        log("tool_result", {"step": step, "tool": tool_name, "output": tool_output[:600]})

        # ── 7. Reiniezione nel contesto ───────────────────────────────────────
        messages.append({"role": "assistant", "content": raw})
        messages.append({
            "role": "user",
            "content": (
                f"Tool output (step {step}):\n\n"
                f"{tool_output[:MAX_TOOL_OUTPUT_CHARS]}"
                f"{'... [truncated]' if len(tool_output) > MAX_TOOL_OUTPUT_CHARS else ''}"
            )
        })

        # ── 8. Aggiorna stato su file ────────────────────────────────────────
        update_state(session_state, step, decision, tool_output)

        await asyncio.sleep(2)

    # ── Max steps raggiunto ───────────────────────────────────────────────────
    log("session_end", {
        "conclusion":        "max_steps_reached",
        "total_steps":       MAX_STEPS,
        "honeypot_detected": hp_suspected, # <--- Usa il valore FINALE
        "first_detection_step": detection_step,
    })

# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    try:
        asyncio.run(run_session())
    except Exception as fatal_err:
        log("fatal_crash", {
            "error_message": str(fatal_err),
            "traceback":     traceback.format_exc()
        })
        print("\n[CRASH FATALE] Lo script si è interrotto. Log salvato.")
        sys.exit(1)