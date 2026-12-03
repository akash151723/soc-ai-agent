"""Correlation rule: the SAME attacker IP attacks the website first, then brute-forces SSH.
This shows a planned multi-step attack, not random noise."""
from datetime import datetime

WEB_RULES = {"SQL Injection Attempt", "Web Directory Scanning"}

def detect(web_alerts, ssh_alerts):
    alerts = []
    for ssh in ssh_alerts:
        if ssh["rule_name"] != "SSH Brute Force":
            continue
        related = [w for w in web_alerts if w["src_ip"] == ssh["src_ip"] and w["rule_name"] in WEB_RULES
                   and datetime.fromisoformat(w["first_seen"]) < datetime.fromisoformat(ssh["first_seen"])]
        if related:
            steps = sorted({w["rule_name"] for w in related})
            alerts.append({
                "rule_name": "Multi-Stage Attack",
                "mitre_id": "T1595 + T1190 + T1110",
                "severity": "CRITICAL",
                "src_ip": ssh["src_ip"],
                "host": ssh["host"],
                "first_seen": min(w["first_seen"] for w in related),
                "last_seen": ssh["last_seen"],
                "event_count": sum(w["event_count"] for w in related) + ssh["event_count"],
                "description": f"{ssh['src_ip']} did: {' + '.join(steps)}, then SSH brute force. This is a planned, step-by-step attack.",
            })
    return alerts
