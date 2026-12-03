"""Detection rule: SSH brute force (MITRE ATT&CK T1110 - Brute Force).

Two ways to catch it:
  FAST: 5 or more failed logins from one IP within 2 minutes.
  SLOW: 15 or more failed logins from one IP within 1 hour (attackers who go slowly to hide).
Exception: an internal IP that only tried ONE account a few times is probably a person mistyping.
"""
from collections import defaultdict
from datetime import datetime, timedelta

THRESHOLD = 5
WINDOW_SECONDS = 120
SLOW_THRESHOLD = 15
SLOW_WINDOW_SECONDS = 3600
INTERNAL_PREFIXES = ("10.", "192.168.", "172.16.")
TYPO_MAX_ATTEMPTS = 15      # an internal single-account burst this big is NOT a typo any more

def _best_window(times, window, threshold):
    """Find the biggest group of attempts that fit inside `window` and has at least `threshold` attempts."""
    left, best = 0, None
    for right in range(len(times)):
        while times[right] - times[left] > window:
            left += 1
        if right - left + 1 >= threshold and (best is None or right - left > best[1] - best[0]):
            best = (left, right)
    return best

def detect(events):
    by_ip = defaultdict(list)
    for e in events:
        by_ip[e["src_ip"]].append((datetime.fromisoformat(e["timestamp"]), e["user"]))

    alerts = []
    for ip, items in by_ip.items():
        items.sort()
        times = [t for t, _ in items]
        best = _best_window(times, timedelta(seconds=WINDOW_SECONDS), THRESHOLD)
        kind = "fast"
        if best is None:
            best = _best_window(times, timedelta(seconds=SLOW_WINDOW_SECONDS), SLOW_THRESHOLD)
            kind = "slow"
        if best is None:
            continue

        chunk = items[best[0]:best[1] + 1]
        users = {u for _, u in chunk}
        if ip.startswith(INTERNAL_PREFIXES) and len(users) == 1 and len(chunk) < TYPO_MAX_ATTEMPTS:
            continue    # probably one person mistyping their own password

        first, last = chunk[0][0], chunk[-1][0]
        if kind == "fast":
            text = f"{len(chunk)} failed SSH logins from {ip} within {WINDOW_SECONDS}s"
        else:
            minutes = max(1, int((last - first).total_seconds() // 60))
            text = f"{len(chunk)} failed SSH logins from {ip} spread over {minutes} minutes (slow brute force)"
        alerts.append({
            "rule_name": "SSH Brute Force",
            "mitre_id": "T1110",
            "severity": "MEDIUM",  # real scoring happens in app/severity.py
            "src_ip": ip,
            "host": "web-server-01",
            "first_seen": first.isoformat(),
            "last_seen": last.isoformat(),
            "event_count": len(chunk),
            "description": text,
        })
    return alerts
