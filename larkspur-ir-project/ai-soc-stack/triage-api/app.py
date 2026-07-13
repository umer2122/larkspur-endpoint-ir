from flask import Flask, request, jsonify
import requests
import json
import sqlite3
import datetime
import os
import urllib3
import winrm
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
WAZUH_API_URL = "https://192.168.56.112:55000"
WAZUH_API_USER = "wazuh-wui"
WAZUH_API_PASS = "vgMtTOPcFU*8k78vq3jvezd*Lg2.HAKg"
ACTION_COMMANDS = {
    "disable_account": "lock-linux-account0",
}
WINDOWS_HOST = "192.168.56.114"
WINDOWS_USER = "user"
WINDOWS_PASS = "2122"

app = Flask(__name__)

OLLAMA_URL = "http://ollama:11434/api/generate"
MODEL = "qwen2.5:0.5b"
DB_PATH = "/data/audit.db"

# --- Hardcoded allowlist: rule_id -> permitted action ---
# This is the ONLY place remediation actions are decided.
# The AI's classification must match this list; it cannot invent actions.
ALLOWLIST = {
    "100011": "isolate_host",      # LSASS access / credential dumping
    "100012": "disable_account",   # sudoers/group modification
    "100013": "disable_account",   # privileged exec by non-root
    "100014": "isolate_host",      # admin share lateral movement
}

VALID_CLASSIFICATIONS = ["isolate_host", "disable_account", "none"]


def get_wazuh_token():
    resp = requests.get(
        f"{WAZUH_API_URL}/security/user/authenticate?raw=true",
        auth=(WAZUH_API_USER, WAZUH_API_PASS),
        verify=False,
        timeout=15
    )
    resp.raise_for_status()
    return resp.text


def execute_active_response(agent_id, action, target_user):
    command = ACTION_COMMANDS.get(action)
    if not command:
        return {"error": f"No AR command mapped for action: {action}"}

    token = get_wazuh_token()
    resp = requests.put(
        f"{WAZUH_API_URL}/active-response?agents_list={agent_id}",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json"
        },
        json={"command": command, "arguments": [target_user]},
        verify=False,
        timeout=15
    )
    return resp.json()

def isolate_windows_host():
    try:
        session = winrm.Session(WINDOWS_HOST, auth=(WINDOWS_USER, WINDOWS_PASS), transport='ntlm')
        ps_script = '''
        $ProgressPreference = "SilentlyContinue"; 
        Remove-NetFirewallRule -DisplayName "WAZUH_ISOLATION*" -ErrorAction SilentlyContinue
        New-NetFirewallRule -DisplayName "WAZUH_ISOLATION" -Direction Outbound -Action Block -RemoteAddress "0.0.0.0/0"
        New-NetFirewallRule -DisplayName "WAZUH_ISOLATION_ALLOW_MGR" -Direction Outbound -Action Allow -RemoteAddress "192.168.56.112"
        New-NetFirewallRule -DisplayName "WAZUH_ISOLATION_IN" -Direction Inbound -Action Block -RemoteAddress "0.0.0.0/0"
        New-NetFirewallRule -DisplayName "WAZUH_ISOLATION_ALLOW_MGR_IN" -Direction Inbound -Action Allow -RemoteAddress "192.168.56.112"
        '''
        r = session.run_ps(ps_script)
        return {"status_code": r.status_code, "output": r.std_out.decode(), "error": r.std_err.decode()}
    except Exception as e:
        return {"status_code": -1, "output": "", "error": str(e)}

def verify_account_locked(agent_id, target_user):
    # Re-check via a fresh Active Response call that just reports status, not a state change.
    # Simpler and more reliable: query Wazuh's syscollector/agent info isn't practical here,
    # so we use a dedicated lightweight AR "check" command that echoes passwd -S output to the log.
    try:
        token = get_wazuh_token()
        resp = requests.put(
            f"{WAZUH_API_URL}/active-response?agents_list={agent_id}",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json={"command": "check-lock-status0", "arguments": [target_user]},
            verify=False, timeout=15
        )
        return {"dispatched": True, "detail": resp.json()}
    except Exception as e:
        return {"dispatched": False, "detail": str(e)}

def verify_isolation(agent_id):
    try:
        session = winrm.Session(WINDOWS_HOST, auth=(WINDOWS_USER, WINDOWS_PASS), transport='ntlm')
        r = session.run_ps('$ProgressPreference = "SilentlyContinue"; (Get-NetFirewallRule -DisplayName "WAZUH_ISOLATION" -ErrorAction SilentlyContinue).Enabled')
        output = r.std_out.decode().strip()
        verified = (output == "True")
        return {"verified": verified, "raw_output": output}
    except Exception as e:
        return {"verified": False, "error": str(e)}

def rollback_windows_isolation():
    try:
        session = winrm.Session(WINDOWS_HOST, auth=(WINDOWS_USER, WINDOWS_PASS), transport='ntlm')
        r = session.run_ps('$ProgressPreference = "SilentlyContinue"; Remove-NetFirewallRule -DisplayName "WAZUH_ISOLATION*" -ErrorAction SilentlyContinue')
        return {"status_code": r.status_code, "output": r.std_out.decode(), "error": r.std_err.decode()}
    except Exception as e:
        return {"status_code": -1, "output": "", "error": str(e)}

def init_db():
    os.makedirs("/data", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            rule_id TEXT,
            agent_name TEXT,
            ai_summary TEXT,
            ai_classification TEXT,
            action_taken TEXT,
            status TEXT
        )
    """)
    conn.commit()
    conn.close()


def log_audit(rule_id, agent_name, summary, classification, action, status):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO audit_log (timestamp, rule_id, agent_name, ai_summary, ai_classification, action_taken, status) VALUES (?,?,?,?,?,?,?)",
        (datetime.datetime.utcnow().isoformat(), rule_id, agent_name, summary, classification, action, status)
    )
    conn.commit()
    conn.close()

def ask_ollama(alert_json):
    prompt = f"""You are a SOC alert triage assistant. Respond with ONLY a valid JSON object, nothing else.

Given this security alert, write a one-sentence plain-English summary, and classify it as "assessment".
Use "LIKELY_FALSE_POSITIVE" ONLY if the alert describes routine, expected administrative activity with no signs of compromise.
Use "GENUINE_THREAT" if the alert mentions any of:unauthorized access, lateral movement, malicious activity, credential theft, suspicious IPs, or policy violations.

Alert:
{json.dumps(alert_json)[:1500]}

Respond in this exact format:
{{"summary": "...", "assessment": "GENUINE_THREAT"}}
"""
    resp = requests.post(OLLAMA_URL, json={
        "model": MODEL,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {"num_predict":80, "temperature":0}
    }, timeout=120)
    resp.raise_for_status()
    raw = resp.json().get("response", "{}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        parsed = {"summary": "AI response unparseable", "assessment": "GENUINE_THREAT"}
    if parsed.get("assessment") not in ["GENUINE_THREAT", "LIKELY_FALSE_POSITIVE"]:
        parsed["assessment"] = "GENUINE_THREAT"
    return parsed


@app.route("/webhook", methods=["POST"])
def webhook():
    alert = request.get_json(force=True)
    rule_id = str(alert.get("rule", {}).get("id", ""))
    agent_name = alert.get("agent", {}).get("name", "unknown")

    ai_result = ask_ollama(alert)
    summary = ai_result.get("summary", "")
    assessment = ai_result.get("assessment", "GENUINE_THREAT")

    allowed_action = ALLOWLIST.get(rule_id)
    action = "none"
    action_status = "SKIPPED_NO_RULE_MATCH"


    if allowed_action and assessment == "GENUINE_THREAT":
        action = allowed_action
        if action == "disable_account":
            agent_id = "005"
            target_user = "testuser1"  # Hardcoded for demo
            ar_result = execute_active_response(agent_id, action, target_user)
            action_status = f"EXECUTED:{ar_result.get('message', ar_result.get('error','unknown'))}"
        elif action == "isolate_host":
            win_result = isolate_windows_host()
            if win_result["status_code"] == 0:
                verification = verify_isolation(agent_id)
                if verification.get("verified"):
                    action_status = "EXECUTED_AND_VERIFIED:host_isolated_via_winrm"
                else:
                    action_status = "EXECUTED_BUT_UNVERIFIED:host_isolated_via_winrm"
            else:
                action_status = f"FAILED:{win_result['error']}"
        else:
            action_status = "SKIPPED_UNKNOWN_ACTION"
    elif allowed_action and assessment == "LIKELY_FALSE_POSITIVE":
        action_status = "SUPPRESSED_BY_AI" 
    log_audit(rule_id, agent_name, summary, assessment, action, action_status)

    return jsonify({
        "rule_id": rule_id,
        "agent": agent_name,
        "summary": summary,
        "assessment": assessment,
        "action": action,
        "status": action_status
    })

@app.route("/rollback", methods=["POST"])
def rollback():
    data = request.get_json(force=True)
    action = data.get("action")
    agent_id = data.get("agent_id")
    target_user = data.get("target_user", "testuser1")

    if action == "disable_account":
        token = get_wazuh_token()
        resp = requests.put(
            f"{WAZUH_API_URL}/active-response?agents_list={agent_id}",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json={"command": "unlock-linux-account0", "arguments": [target_user]},
            verify=False, timeout=15
        )
        return jsonify(resp.json())
    elif action == "isolate_host":
        result = rollback_windows_isolation()
        return jsonify(result)
    else:
        return jsonify({"error": "unknown rollback action"}), 400

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
