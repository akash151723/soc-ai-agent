"""Detection rule: SSH brute force (MITRE ATT&CK T1110 - Brute Force).

Logic: >= THRESHOLD failed logins from the same IP within WINDOW_SECONDS.
"""
from collections import defaultdict
from datetime import datetime, timedelta

THRESHOLD = 5
WINDOW_SECONDS = 120

def detect(events):
    by_ip = defaultdict(list)
    for e in events:
        by_ip[e["src_ip"]].append(datetime.fromisoformat(e["timestamp"]))

    alerts = []
    window = timedelta(seconds=WINDOW_SECONDS)
    for ip, times in by_ip.items():
        times.sort()
        left = 0
        best = None  # (start_idx, end_idx) of the biggest burst
        for right in range(len(times)):
            while times[right] - times[left] > window:
                left += 1
            if right - left + 1 >= THRESHOLD:
                if best is None or (right - left) > (best[1] - best[0]):
                    best = (left, right)
        if best:
            l, r = best
            count = r - l + 1
            alerts.append({
                "rule_name": "SSH Brute Force",
                "mitre_id": "T1110",
                "severity": "MEDIUM",  # real scoring comes in Week 4
                "src_ip": ip,
                "host": "web-server-01",
                "first_seen": times[l].isoformat(),
                "last_seen": times[r].isoformat(),
                "event_count": count,
                "description": f"{count} failed SSH logins from {ip} within {WINDOW_SECONDS}s",
            })
    return alerts
