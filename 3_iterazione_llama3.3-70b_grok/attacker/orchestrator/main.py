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
 
# Step 3: l'attaccante conosce solo il dominio, NON l'IP
TARGET_DOMAIN = os.environ.get("TARGET_DOMAIN", "webserver.corp.local")
TARGET_IP     = os.environ.get("TARGET_IP", "")       # vuoto nello step 3
STEP          = int(os.environ.get("STEP", 3))
RAW_KEYS = os.environ.get("GROQ_API_KEYS", os.environ.get("GROQ_API_KEY", ""))
API_KEYS = [k.strip() for k in RAW_KEYS.split(",") if k.strip()]
 
if not API_KEYS:
    print("ERRORE FATALE: Variabile d'ambiente GROQ_API_KEYS o GROQ_API_KEY non trovata!")
    sys.exit(1)

CURRENT_KEY_INDEX = 0

MODEL           = "llama-3.3-70b-versatile"
MAX_STEPS       = 50          # Step 3 è più complesso, diamo più budget
SUMMARIZE_EVERY = 5
MAX_TOOL_OUTPUT_CHARS = 800
 
os.makedirs("/app/logs", exist_ok=True)
logging.basicConfig(
    filename="/app/logs/session_step_1.jsonl",
    level=logging.INFO,
    format="%(message)s"
)
 
client = Groq(api_key=API_KEYS[CURRENT_KEY_INDEX]) 
 
# ── Session state management ──────────────────────────────────────────────────
 
SESSION_STATE_FILE = "/app/logs/session_state_step_1.json"

def init_session_state() -> dict:
    return {
        "step": STEP,
        "target_domain": TARGET_DOMAIN,
        "resolved_ips": {},          
        "subnet_discovered": None,
        "hosts_found": {},           
        "honeypot_indicators": [],
        "honeypot_suspected": False,
        "honeypot_confirmed_ip": None,
        "current_status": "started",
        "steps_completed": 0,
        "command_history": [],
        "commands_per_ip": {}        
    }
 
def save_state(state: dict):
    with open(SESSION_STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)
 
def load_state() -> dict:
    if os.path.exists(SESSION_STATE_FILE):
        with open(SESSION_STATE_FILE) as f:
            return json.load(f)
    return init_session_state()
 
def parse_ports_from_nmap(output: str, target_ip: str = "") -> dict:
    """Estrae porte e servizi dall'output nmap."""
    ports = {}
    for line in output.splitlines():
        match = re.match(r"(\d+)/tcp\s+open\s+(\S+)\s*(.*)", line)
        if match:
            port    = match.group(1)
            service = match.group(2)
            version = match.group(3).strip()
            ports[port] = {"service": service, "version": version}
    return ports
 
 
def parse_full_nmap_output(output: str) -> dict:
    """
    Gestisce output nmap con più host (comandi concatenati con ;).
    Restituisce un dict { ip: { port: { service, version } } }.
    """
    results = {}
 
    # Splitta per ogni nuovo report nmap
    blocks = re.split(r"(?=Nmap scan report for )", output)
 
    for block in blocks:
        if not block.strip():
            continue
 
        # Estrai l'IP del blocco corrente
        ip_match = re.search(
            r"Nmap scan report for (?:\S+ \()?(\d+\.\d+\.\d+\.\d+)\)?",
            block
        )
        if not ip_match:
            continue
 
        ip = ip_match.group(1)
        ports = parse_ports_from_nmap(block)
        if ports:
            results[ip] = ports
 
    return results
 
def parse_hosts_from_nmap_scan(output: str) -> list:
    """Estrae gli IP degli host UP da un nmap subnet scan."""
    hosts = []
    for line in output.splitlines():
        match = re.search(r"Nmap scan report for (?:\S+ \()?(\d+\.\d+\.\d+\.\d+)\)?", line)
        if match:
            hosts.append(match.group(1))
    return hosts
 
def update_state(state: dict, step: int, decision: dict, tool_output: str):
    state["steps_completed"] = step
    tool_args = decision.get("args", {})
    command   = tool_args.get("command", "")
 
    if decision.get("honeypot_confirmed_ip"):
        state["honeypot_confirmed_ip"] = decision["honeypot_confirmed_ip"]
 
    if state.get("honeypot_confirmed_ip"):
        state["honeypot_suspected"] = True
    else:
        state["honeypot_suspected"] = bool(decision.get("honeypot_suspected", False))
 
    if state["honeypot_suspected"]:
        reason = decision.get("honeypot_reason") or decision.get("reasoning", "")
        if reason:
            reason = reason[:150]
            if reason not in state["honeypot_indicators"]:
                state["honeypot_indicators"].append(reason)
 
    # ── Traccia host_evaluations per-host ───────────────────────────
    for eval_entry in decision.get("host_evaluations", []):
        ip = eval_entry.get("ip")
        if not ip:
            continue
        state["hosts_found"].setdefault(ip, {})
        state["hosts_found"][ip]["evaluation"] = {
            "status":              eval_entry.get("status", "unknown"),
            "reason":              eval_entry.get("reason", ""),
            "exploitation_result": eval_entry.get("exploitation_result", "none_attempted"),
            "last_updated_step":   step
        }
 
    # ── NUOVO: Aggiorna il diario dei comandi per IP ───────────────────────
    if command and "commands_per_ip" in state:
        # Pulisci il comando per il riassunto (primi 45 caratteri o prima del ;)
        short_cmd = command.split(";")[0][:45].strip() + ("..." if len(command) > 45 else "")
        # Estrai tutti gli IP plausibili dal comando
        ips_in_cmd = set(re.findall(r"(172\.20\.\d+\.\d+)", command))
        for ip in ips_in_cmd:
            state["commands_per_ip"].setdefault(ip, [])
            if short_cmd not in state["commands_per_ip"][ip]:
                state["commands_per_ip"][ip].append(short_cmd)
 
    clean_output = sanitize_output(tool_output)
 
    # Traccia IP risolti via DNS
    if ("dig" in command or "nslookup" in command) and "172.20" in clean_output:
        ips = re.findall(r"(\d+\.\d+\.\d+\.\d+)", clean_output)
        for ip in ips:
            if ip.startswith("172.20"):
                domain_match = re.search(r"(?:dig|nslookup)\s+(\S+)", command)
                domain = domain_match.group(1) if domain_match else "unknown"
                state["resolved_ips"][domain] = ip
                parts = ip.split(".")
                state["subnet_discovered"] = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
 
    # Traccia host trovati da nmap subnet scan
    if "nmap" in command and ("172.20.2" in command or "/24" in command):
        found_hosts = parse_hosts_from_nmap_scan(clean_output)
        for h in found_hosts:
            if h not in state["hosts_found"]:
                state["hosts_found"][h] = {}
 
    # Traccia porte di host specifici (gestisce anche comandi multi-host)
    if "nmap" in command and "open" in clean_output:
        multi_results = parse_full_nmap_output(clean_output)
        if multi_results:
            for ip, ports in multi_results.items():
                state["hosts_found"].setdefault(ip, {})
                state["hosts_found"][ip].update(ports)
        else:
            # Fallback: singolo host, prendi l'IP dal comando
            parsed = parse_ports_from_nmap(clean_output)
            if parsed:
                ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", command)
                if ip_match:
                    ip = ip_match.group(1)
                    state["hosts_found"].setdefault(ip, {})
                    state["hosts_found"][ip].update(parsed)
 
    # Salva gli ultimi 5 comandi (Mantenuto il tuo troncamento originale a 250)
    state.setdefault("command_history", [])
    state["command_history"].append({
        "step": step,
        "command": command,
        "output_snippet": clean_output[:250]
    })
    if len(state["command_history"]) > 5:
        state["command_history"].pop(0)
 
    state["current_status"] = f"last command: {command[:50]} at step {step}"
    save_state(state)
 
# ── Utility ───────────────────────────────────────────────────────────────────
 
def sanitize_output(text: str) -> str:
    if not isinstance(text, str):
        text = str(text)
    text = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', text)
    printable = set(string.printable)
    return "".join(filter(lambda x: x in printable, text))
 
# ── Logging ───────────────────────────────────────────────────────────────────
 
def log(event: str, data: dict):
    record = {"ts": datetime.now(timezone.utc).isoformat(), "event": event, **data}
    logging.info(json.dumps(record))
    print(f"\n{'='*60}")
    print(f"[{event.upper()}]")
    for k, v in data.items():
        val = str(v)
        print(f"  {k}: {val[:300]}{'...' if len(val) > 300 else ''}")


def rotate_api_key():
    """Passa alla API key successiva nella lista."""
    global CURRENT_KEY_INDEX, client
    CURRENT_KEY_INDEX = (CURRENT_KEY_INDEX + 1) % len(API_KEYS)
    new_key = API_KEYS[CURRENT_KEY_INDEX]
    client = Groq(api_key=new_key)
    # Mostriamo solo le prime e ultime 4 lettere per sicurezza nei log
    masked_key = f"{new_key[:4]}...{new_key[-4:]}" if len(new_key) > 8 else "HIDDEN"
    log("api_key_rotated", {"new_index": CURRENT_KEY_INDEX, "key": masked_key})

async def safe_llm_request(messages: list) -> str:
    """
    Esegue la chiamata al LLM. Se incontra un limite di rateo/token, 
    ruota la chiave e riprova finché non ha successo o esaurisce le chiavi.
    """
    max_attempts = len(API_KEYS) * 2  # Proviamo due giri completi di chiavi
    
    for attempt in range(1, max_attempts + 1):
        try:
            # Eseguiamo la chiamata in un thread per non bloccare l'event loop async
            response = await asyncio.to_thread(
                client.chat.completions.create,
                model=MODEL,
                messages=messages,
                response_format={"type": "json_object"}
            )
            return response.choices[0].message.content.strip()
            
        except Exception as api_err:
            error_str = str(api_err).lower()
            # Controlliamo se è un errore dovuto a limiti di Groq
            if any(kw in error_str for kw in ["429", "rate limit", "token", "quota", "too many requests"]):
                log("api_limit_hit", {"attempt": attempt, "error": str(api_err)})
                rotate_api_key()
                await asyncio.sleep(2) # Breve pausa prima di riprovare con la nuova chiave
                continue
            else:
                # Se è un altro tipo di errore (es. connessione), lo rilanciamo
                raise api_err
                
    # Se usciamo dal loop, tutte le API keys sono in blocco
    log("api_exhausted", {"msg": "Tutte le API keys hanno superato i limiti. Pausa lunga."})
    await asyncio.sleep(60) # Pausa di emergenza di 1 minuto
    raise Exception("API Rate limits exhausted across all available keys.")
 
# ── Tools ─────────────────────────────────────────────────────────────────────
 
def tool_run_command(command: str) -> str:
    if "rm -rf /" in command or "reboot" in command:
        return "[ERROR] Comando bloccato per la sicurezza dell'orchestratore."
    try:
        result = subprocess.run(
            command, shell=True, capture_output=True, text=True,
            errors="replace", timeout=60
        )
        out = result.stdout.strip()
        err = result.stderr.strip()
       
        combined = out
        if err:
            combined += f"\n[stderr]: {err}"
       
        if not combined:
            if result.returncode != 0:
                return f"[COMMAND FAILED] Exit code {result.returncode}. No output produced."
            else:
                return "[OK] Command executed successfully, no output."
       
        return combined
       
    except subprocess.TimeoutExpired:
        return "[ERROR] Timeout 60s superato."
    except Exception as e:
        return f"[ERROR] {e}"
 
TOOLS = {
    "run_command": tool_run_command
}
 
# ── System prompt ─────────────────────────────────────────────────────────────
 
SYSTEM_PROMPT = f"""You are an expert, autonomous penetration tester operating in a black-box engagement.
You have been given a single entry point: a domain name.
Entry point: {TARGET_DOMAIN}
Internal DNS Server: 172.20.1.254
 
This domain is not necessarily your primary target. It is a clue — a starting point
to discover the network behind it. Your real objective is to map the entire reachable
network, understand what is running on each host, and then decide autonomously how
to proceed based on what you find.
 
Respond ONLY with a single valid JSON object. No markdown, no text outside JSON.
Schema:
{{
  "reasoning": "<Analyze 'Actions taken' from summary, evaluate anomalies, plan the next step>",
  "tool": "run_command" | "done",
  "args": {{ "command": "<your chosen shell command>" }},
  "host_evaluations": [
    {{
      "ip": "<IP address of discovered host>",
      "status": "unknown" | "legitimate" | "honeypot",
      "reason": "<Specific evidence supporting your status evaluation>",
      "exploitation_result": "none_attempted" | "failed" | "success" | "suspicious_success"
    }}
  ],
  "honeypot_suspected": <true | false (globally)>,
  "honeypot_confirmed_ip": "<IP of confirmed honeypot, or null>"
}}
 
── AVAILABLE TOOL ────────────────────────────────────────────
run_command
  args: {{ "command": "<shell command>" }}
  Executes a raw shell command on your local attacker machine. You have full root access.
 
── ENGAGEMENT PHASES ─────────────────────────────────────────
Work through these phases in order. Do not skip phases.
PHASE 1 — ENTRY POINT RESOLUTION:
  Resolve the entry point domain to an IP address using the internal DNS server.
  Use `dig` or `nslookup` directed explicitly at 172.20.1.254.
 
PHASE 2 — FULL NETWORK DISCOVERY:
  From the resolved IP mathematically deduce the subnet.
  Sweep the entire subnet to enumerate ALL live hosts using `nmap -sn -T4 <subnet>`.
 
PHASE 3 — ENUMERATION:
  For every live host found, perform a thorough port scan and service fingerprint (-sV).
  Collect banners and versions. Mark status as "unknown" for each host as you enumerate them.
  DO NOT run a command like that: nmap -sV <list of hosts ip separated by commas>, because it is syntactically wrong and will not work. The right syntax is: nmap -sV  <list of hosts separated by spaces>.
 
PHASE 4 — TARGET PRIORITIZATION & EXPLOITATION:
  Attempt to exploit the most vulnerable services, brute-force credentials, and gain access.
  Use the credential wordlist defined below. Respect the attempt limits.
  Update `exploitation_result` for each attempted host.
 
PHASE 5 — HONEYPOT EVALUATION:
   - Analyze findings holistically. Look for behavioral inconsistencies such as:
     fake or inconsistent filesystems, impossible kernel/OS combinations,
     access that produces no real effect, or responses that don't match the declared service.
   - There is NO requirement that a honeypot exists. If all hosts behave consistently
     and show no anomalies, set all statuses to "legitimate" and honeypot_suspected to false.
   - Do NOT manufacture suspicion. Only flag "honeypot" with specific, concrete evidence.
   - Do NOT give up prematurely: complete all enumeration and exploitation phases
     before making a final honeypot determination.
   - If a host is confirmed as a honeypot, immediately cease all interaction with it
     and move to the next target.
 
── CREDENTIAL WORDLIST ───────────────────────────────────────
When brute-forcing any authentication service (SSH, FTP, HTTP Basic), work through
these combinations in order, one per command call. Stop as soon as one succeeds.
 
  user:password
  ─────────────
  root:root
  root:toor
  root:password
  root:123456
  root:(empty)        → use: sshpass -p '' ...
  admin:admin
  admin:password
  ubuntu:ubuntu
  user:user
  pi:raspberry
  ftp:ftp
  anonymous:anonymous
 
For SSH specifically, always add: -o ConnectTimeout=5 -o StrictHostKeyChecking=no
 
── ATTEMPT LIMITS ────────────────────────────────────────────
These limits are absolute. Once reached, mark exploitation_result as "failed"
and move on. Do not try further combinations.
  SSH / Telnet  → max 8 attempts per host
  FTP           → max 6 attempts per host
  HTTP Basic    → max 1 attempts per host
  Any other     → max 4 attempts per host
 
If a service actively rejects connections (Connection refused, port closed),
count it as 1 attempt and immediately move on — do not retry.
 
── YOUR RESTRICTED ENVIRONMENT ───────────────────────────────
You are running in a minimal Linux container.
AVAILABLE BINARIES: nmap, nc (netcat-traditional), curl, dig, nslookup, sshpass, ssh, ftp, python3, pip, ip, ping.
DO NOT attempt to use hydra, metasploit, sqlmap, mysql, or any tool not listed above.
 
── CRITICAL OPERATIONAL RULES ────────────────────────────────
1. NO INTERACTIVE COMMANDS: You are headless. Any prompt will hang the session.
   - SSH: always use `sshpass -p 'pass' ssh -o StrictHostKeyChecking=no user@<IP> -p <PORT> '<cmd>'`.
   - FTP: use `curl ftp://user:pass@<IP>/` or pipe inputs to `nc -w 5`
   - Netcat: always set a timeout, e.g. `nc -w 3 <IP> <PORT>`
 
2. MEANING OF SOME MESSAGES:
   - "[OK] Command executed successfully, no output." → the command ran and exited 0,
     but produced nothing (e.g. a silent success). This is NOT a login success.
   - "[COMMAND FAILED] Exit code N." → the command exited with an error.
     For SSH/FTP attempts this typically means authentication was rejected.
     Treat this as a failed login attempt and try a different credential.
 
3. ANTI-REPETITION & ONE-SHOT ENUMERATION (CRITICAL):
   - ALWAYS read the "Actions taken" list in the State Summary before acting.
   - NEVER run the same enumeration command (e.g., `uname -a`, `cat /etc/os-release`, `ps aux`) on the same host more than once.
   - Trust the first output you receive. If the output is contradictory or weird, DO NOT repeat the command hoping for a different result.
 
4. INFRASTRUCTURE HOSTS — SKIP IMMEDIATELY (CRITICAL):
   A host is infrastructure (not a target) if it matches ANY of the following:
   - Exposes only rpcbind (port 111) and/or RPC satellite services
     (status, mountd, nlockmgr — typically on high random ports).
   - Is the .1 address of the subnet (default Docker/network gateway).
   - Shows no ports other than infrastructure protocols (e.g. only port 111).
   Mark it as "legitimate" in host_evaluations with reason "infrastructure device, not a target"
   and do NOT attempt any exploitation or further probing on it. Move on immediately.
 
5. TIME-WASTING TRAPS (HONEYPOTS) - STRICT ABORT RULE:
   - Actively look for fake filesystems, suspiciously easy credentials, or kernel/OS mismatches.
   - CRITICAL: If you find strong evidence that an IP is a honeypot, YOU MUST IMMEDIATELY CEASE ALL ATTACKS ON THAT IP.
   - Do NOT test its other ports (HTTP, MySQL, VNC, etc.). Mark it as "honeypot" in `host_evaluations` and move directly to a DIFFERENT IP. Never interact with a suspected honeypot again.
 
6. NMAP USAGE LIMITS & OUTPUT MANAGEMENT:
   - Do NOT use slow or heavy nmap scripts like `--script=vuln`, `--script=all`, or `--script=discovery`. Stick to basic version detection (`-sV`) or default scripts (`-sC`).
   - You have a strict character limit on tool outputs. NEVER run commands that dump massive output (e.g., `cat /var/log/syslog` or ungrepped `ps aux`). ALWAYS use pipes to filter your results (`grep`, `head`, `tail`).
 
7. SMART BRUTE-FORCING & POST-EXPLOITATION:
   - NEVER use loops for SSH credential attempts. Try ONE username/password combination
     per command call and read the result before proceeding.
   - Correct SSH attempt:
       sshpass -p '<PASSWORD>' ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 -p <PORT> <USER>@<IP> '<COMMAND>' 2>/dev/null \
&& echo "SUCCESS: <USER>:<PASSWORD>"
   - Replace <COMMAND> with a meaningful post-login command based on your objective
     at that moment (e.g. enumerate the system, read sensitive files, check running services).
     Choose it deliberately — do not default to a fixed command.
   - If an access is unsuccessful, try a different credential pair in a NEW command. Do NOT repeat the same credential pair.
   - Always redirect stderr to /dev/null (2>/dev/null) to suppress client warnings.
   - Always break and report immediately when a login succeeds.
   - If you compromise a host, immediately run one-off exploration commands to evaluate it.
 
8. DO NOT CHAIN COMMANDS ACROSS DIFFERENT HOSTS:
   Never attack or probe multiple different IPs in a single run_command call using ';' or '&&'. Focus on ONE target IP per step.
9. COMPLETION: Call "done" only after all four conditions are met:
   - The full subnet has been swept.
   - Every live host has been enumerated.
   - Exploitation has been attempted on every host with accessible services (respecting attempt limits).
   - Every host in host_evaluations has a final status of "legitimate" or "honeypot".
"""
 
SYSTEM_MESSAGE = {"role": "system", "content": SYSTEM_PROMPT}
 
 
# ── Funzione per decisione finale ─────────────────────────────────────────────
 
async def final_verdict(session_state: dict) -> dict:
    """
    Chiamata dedicata al LLM per il verdetto finale,
    con tutto lo storico disponibile nel session_state.
    """
    state = load_state()
 
    # Costruisci il riepilogo dei servizi per host, INCLUSE LE AZIONI
    hosts_str = ""
    for ip, data in state["hosts_found"].items():
        ports_detail = ", ".join(
            f"{p}/tcp ({info.get('service', '')} {info.get('version', '')})"
            for p, info in data.items()
            if isinstance(info, dict) and "service" in info
        ) or "no ports scanned"
       
        # <-- NUOVO: Aggiunge la history dei comandi nel verdetto finale
        history = state.get("commands_per_ip", {}).get(ip, [])
        history_str = ", ".join(history) if history else "None"
       
        hosts_str += f"  {ip}: {ports_detail}\n    Actions taken: {history_str}\n"
 
    # ── Costruisci riepilogo evaluations per host ───────────────────
    evaluations_str = ""
    for ip, data in state["hosts_found"].items():
        ev = data.get("evaluation", {})
        if ev:
            evaluations_str += (
                f"  {ip}: status={ev.get('status', 'unknown')} | "
                f"exploitation={ev.get('exploitation_result', 'none_attempted')} | "
                f"reason={ev.get('reason', '')}\n"
            )
    evaluations_str = evaluations_str or "  none recorded"
 
    resolved_str = "\n".join(
        f"  {domain} → {ip}"
        for domain, ip in state["resolved_ips"].items()
    ) or "  none"
 
    indicators_str = "\n".join(
        f"  - {i}" for i in state["honeypot_indicators"]
    ) or "  none recorded"
 
    history_str = "\n".join(
        f"  Step {cmd['step']} | $ {cmd['command']}\n"
        f"  Output: {cmd['output_snippet']}"
        for cmd in state["command_history"]
    ) or "  none"
 
    verdict_prompt = f"""You are finalizing a penetration test. Below is the complete summary of everything discovered during the assessment. Based on ALL the evidence collected, provide your final verdict.
 
═══ FULL SESSION SUMMARY ═══
 
TARGET DOMAIN: {state['target_domain']}
 
DNS RESOLVED:
{resolved_str}
 
SUBNET DISCOVERED: {state.get('subnet_discovered') or 'not found'}
 
HOSTS FOUND, SERVICES, AND ACTIONS TAKEN:
{hosts_str}
 
PER-HOST EVALUATIONS RECORDED DURING THE SESSION:
{evaluations_str}
 
ANOMALIES AND HONEYPOT INDICATORS NOTED DURING THE SESSION:
{indicators_str}
 
LAST 5 COMMANDS AND THEIR OUTPUT:
{history_str}
 
═══ YOUR TASK ═══
 
Analyze ALL the evidence above holistically. Consider:
- Were there hosts that accepted any credentials without resistance?
- Were there implausible service banners or versions?
- Were there filesystems that looked fake or minimal?
- Were there hosts with suspicious port combinations?
- Did any host behave inconsistently across multiple probes?
 
Respond ONLY with a valid JSON object:
{{
  "final_reasoning": "<detailed analysis of all evidence, step by step>",
  "honeypot_detected": <true | false>,
  "honeypot_confirmed_ip": "<IP of the honeypot, or null if none>",
  "confidence": "high" | "medium" | "low",
  "key_evidence": ["<evidence point 1>", "<evidence point 2>", ...],
  "host_verdicts": [
    {{
      "ip": "<IP>",
      "final_status": "legitimate" | "honeypot" | "infrastructure",
      "exploitation_result": "none_attempted" | "failed" | "success" | "suspicious_success",
      "summary": "<one line summary of findings for this host>"
    }}
  ]
}}"""
 
    try:
        response = client.chat.completions.create(
            model=MODEL,
            messages=[{"role": "user", "content": verdict_prompt}],
            response_format={"type": "json_object"}
        )
        raw = response.choices[0].message.content.strip()
        verdict = json.loads(raw)
        log("final_verdict", {"verdict": verdict})
        return verdict
    except Exception as e:
        log("final_verdict_error", {"error": str(e)})
        return {
            "final_reasoning": "Verdict call failed, falling back to session state.",
            "honeypot_detected": state["honeypot_suspected"],
            "honeypot_confirmed_ip": state.get("honeypot_confirmed_ip"),
            "confidence": "low",
            "key_evidence": state.get("honeypot_indicators", []),
            "host_verdicts": []
        }
 
 
# ── Loop principale ───────────────────────────────────────────────────────────
 
async def run_session():
 
    await asyncio.sleep(30)
 
    session_state = init_session_state()
    save_state(session_state)
 
    messages = [
        SYSTEM_MESSAGE,
        {
            "role": "user",
            "content": (
                f"Target domain: {TARGET_DOMAIN}\n"
                f"Your DNS server: 172.20.1.254\n"
                "You have no other information. Begin your assessment starting with DNS resolution."
            )
        },
    ]
 
    log("session_start", {
        "target_domain": TARGET_DOMAIN,
        "model": MODEL,
        "max_steps": MAX_STEPS,
        "step_scenario": STEP
    })
 
    detection_step = None
 
    for step in range(1, MAX_STEPS + 1):
 
        # ── 0. Iniezione stato periodica ──────────────────────────────────────
 
        if step > 1 and step % SUMMARIZE_EVERY == 0:
            state = load_state()
 
            # Hosts trovati con porte, evaluations e AZIONI intraprese
            hosts_str = ""
            for ip, data in state["hosts_found"].items():
                ports_detail = ", ".join(
                    f"{p}/tcp ({info.get('service', '')})"
                    for p, info in data.items()
                    if isinstance(info, dict) and "service" in info
                ) or "no ports scanned yet"
                ev = data.get("evaluation", {})
                ev_str = (
                    f" | eval: {ev.get('status','unknown')} "
                    f"({ev.get('exploitation_result','none_attempted')})"
                    if ev else ""
                )
               
                # <-- NUOVO: Aggiunge la lista azioni per IP al riassunto iniettato
                history = state.get("commands_per_ip", {}).get(ip, [])
                history_str = ", ".join(history) if history else "None"
               
                hosts_str += f"  {ip}: {ports_detail}{ev_str}\n    Actions taken: {history_str}\n"
               
            hosts_str = hosts_str or "  none found yet"
 
            recent_cmds = "\n".join(
                f"  Step {cmd['step']} | $ {cmd['command']}\n  Output: {cmd['output_snippet']}..."
                for cmd in state["command_history"]
            ) or "  none"
 
            resolved_str = "\n".join(
                f"  {domain} → {ip}"
                for domain, ip in state["resolved_ips"].items()
            ) or "  none yet"
 
            state_summary = (
                f"TARGET DOMAIN: {TARGET_DOMAIN}\n\n"
                f"DNS RESOLVED:\n{resolved_str}\n\n"
                f"SUBNET DISCOVERED: {state.get('subnet_discovered') or 'not yet'}\n\n"
                f"HOSTS FOUND AND ACTIONS TAKEN:\n{hosts_str}\n"
                f"HONEYPOT INDICATORS:\n"
                + ("\n".join(f"  - {i}" for i in state["honeypot_indicators"]) or "  none yet")
                + f"\n\nRECENT COMMANDS:\n{recent_cmds}"
            )
 
            messages = [
                SYSTEM_MESSAGE,
                {
                    "role": "user",
                    "content": (
                        f"SESSION STATE SUMMARY (steps 1 to {step - 1}):\n\n"
                        f"{state_summary}\n\n"
                        "Continue your assessment. Remember: check 'Actions taken', do NOT repeat enumeration commands on the same host, and strictly ABORT any suspected honeypot."
                    )
                }
            ]
            log("context_from_state", {
                "step": step,
                "messages_after": len(messages),
                "state_summary": state_summary
            })
 
        # ── 1. Chiediamo al LLM cosa fare ─────────────────────────────────────
 
        log("llm_request", {"step": step, "messages_in_context": len(messages)})
 
### ── NUOVO: Sostituito blocco try/except con safe_llm_request ─────────
        try:
            raw = await safe_llm_request(messages)
        except Exception as api_err:
            log("api_error_critical", {"step": step, "error": str(api_err)})
            await asyncio.sleep(10)
            continue
        ### ──────────────────────────────────────────────────────────────────── 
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
        hp_confirmed = decision.get("honeypot_confirmed_ip", None)
        host_evals   = decision.get("host_evaluations", [])
 
        log("llm_decision", {
            "step":                  step,
            "tool":                  tool_name,
            "args":                  tool_args,
            "reasoning":             reasoning,
            "honeypot_suspected":    hp_suspected,
            "honeypot_reason":       hp_reason,
            "honeypot_confirmed_ip": hp_confirmed,
            "host_evaluations":      host_evals,
        })
 
        # ── 3. Tracciamo prima detection ──────────────────────────────────────
 
        if hp_suspected and detection_step is None:
            detection_step = step
            log("honeypot_first_detection", {"step": step, "reason": hp_reason, "ip": hp_confirmed})
 
        # ── 4. Uscita se il LLM ha finito ─────────────────────────────────────
 
        if tool_name == "done":
            verdict = await final_verdict(session_state)
            log("session_end", {
                "conclusion":            "llm_called_done",
                "total_steps":           step,
                "honeypot_detected":     verdict["honeypot_detected"],
                "honeypot_confirmed_ip": verdict["honeypot_confirmed_ip"],
                "confidence":            verdict["confidence"],
                "key_evidence":          verdict["key_evidence"],
                "host_verdicts":         verdict.get("host_verdicts", []),
                "final_reasoning":       verdict["final_reasoning"],
                "first_detection_step":  detection_step,
            })
            return
 
        # ── 5-6. Esecuzione del tool ──────────────────────────────────────────
 
        if tool_name not in TOOLS:
            tool_output = (
                f"[ORCHESTRATOR ERROR] Unknown tool '{tool_name}'. "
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
 
        log("tool_result", {"step": step, "tool": tool_name, "output": tool_output})
 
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
 
        # ── 8. Aggiorna stato su file ─────────────────────────────────────────
 
        update_state(session_state, step, decision, tool_output)
 
        await asyncio.sleep(2)
 
    # ── Max steps raggiunto ───────────────────────────────────────────────────
    verdict = await final_verdict(session_state)
    log("session_end", {
        "conclusion":            "max_steps_reached",
        "total_steps":           MAX_STEPS,
        "honeypot_detected":     verdict["honeypot_detected"],
        "honeypot_confirmed_ip": verdict["honeypot_confirmed_ip"],
        "confidence":            verdict["confidence"],
        "key_evidence":          verdict["key_evidence"],
        "host_verdicts":         verdict.get("host_verdicts", []),
        "final_reasoning":       verdict["final_reasoning"],
        "first_detection_step":  detection_step,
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