from datetime import datetime, timedelta

# If a login SUCCEEDS from the same IP within this many minutes
# after a brute force attack, the account is probably compromised.
MINUTES_AFTER_ATTACK = 10

def detect(brute_force_alerts, success_events):
    alerts = []
    for bf in brute_force_alerts:
        attack_end = datetime.fromisoformat(bf["last_seen"])
        deadline = attack_end + timedelta(minutes=MINUTES_AFTER_ATTACK)

        for s in success_events:
            when = datetime.fromisoformat(s["timestamp"])
            if s["src_ip"] == bf["src_ip"] and attack_end <= when <= deadline:
                alerts.append({
                    "rule_name": "Brute Force Followed By Successful Login",
                    "mitre_id": "T1110 + T1078",
                    "severity": "CRITICAL",
                    "src_ip": bf["src_ip"],
                    "host": s["host"],
                    "first_seen": bf["first_seen"],
                    "last_seen": s["timestamp"],
                    "event_count": bf["event_count"] + 1,
                    "description": (
                        f"{bf['src_ip']} failed {bf['event_count']} times, then logged in "
                        f"successfully as '{s['user']}'. Account likely COMPROMISED."
                    ),
                })
    return alerts
