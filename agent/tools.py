"""The actions the agent is allowed to take.
All actions are SIMULATED: they only print and write to data/actions.log.
Later you can connect them to a real firewall or directory."""
import json
from datetime import datetime

LOG_FILE = "data/actions.log"
KNOWN_BAD_IPS = {"203.0.113.77"}          # pretend threat-intel feed

# Dangerous actions need a human to approve them first.
NEEDS_APPROVAL = {"block_ip", "disable_user", "force_password_reset"}

def _log(tool, args, result):
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps({"time": datetime.now().isoformat(timespec="seconds"),
                            "tool": tool, "args": args, "result": result}) + "\n")

def lookup_ip_reputation(ip):
    result = "KNOWN MALICIOUS (in threat feed)" if ip in KNOWN_BAD_IPS else "no bad reputation found"
    _log("lookup_ip_reputation", {"ip": ip}, result)
    return f"IP {ip}: {result}"

def block_ip(ip):
    _log("block_ip", {"ip": ip}, "simulated firewall block")
    return f"(simulated) Firewall rule added: BLOCK {ip}"

def disable_user(user):
    _log("disable_user", {"user": user}, "simulated account lock")
    return f"(simulated) Account '{user}' disabled"

def force_password_reset(user):
    _log("force_password_reset", {"user": user}, "simulated")
    return f"(simulated) Password reset required for '{user}'"

def create_ticket(title, severity):
    _log("create_ticket", {"title": title, "severity": severity}, "simulated")
    return f"(simulated) Ticket created: [{severity}] {title}"

TOOLS = {
    "lookup_ip_reputation": lookup_ip_reputation,
    "block_ip": block_ip,
    "disable_user": disable_user,
    "force_password_reset": force_password_reset,
    "create_ticket": create_ticket,
}
