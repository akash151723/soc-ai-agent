"""Web attack detection rules.
 - SQL Injection (MITRE T1190): requests containing database-attack text
 - Web Directory Scanning (MITRE T1595): many 'page not found' (404) answers in a short time
"""
import re
from collections import defaultdict
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

SQLI_PATTERNS = [
    r"union\s+select", r"or\s+'?1'?\s*=\s*'?1", r"'\s*--", r";\s*drop\s+table",
    r"sleep\s*\(", r"information_schema", r";\s*select\s",
]
SQLI_MIN_REQUESTS = 2

SCAN_404_THRESHOLD = 15
SCAN_WINDOW_SECONDS = 60

def _alert(name, mitre, ip, host, times, description):
    return {
        "rule_name": name, "mitre_id": mitre, "severity": "MEDIUM",
        "src_ip": ip, "host": host,
        "first_seen": min(times).isoformat(), "last_seen": max(times).isoformat(),
        "event_count": len(times), "description": description,
    }

def detect_sql_injection(web_events):
    hits = defaultdict(list)
    for e in web_events:
        text = unquote_plus(e["path"]).lower()
        if any(re.search(p, text) for p in SQLI_PATTERNS):
            hits[e["src_ip"]].append(e)
    alerts = []
    for ip, evs in hits.items():
        if len(evs) >= SQLI_MIN_REQUESTS:
            times = [datetime.fromisoformat(e["timestamp"]) for e in evs]
            alerts.append(_alert("SQL Injection Attempt", "T1190", ip, evs[0]["host"], times,
                                 f"{len(evs)} requests from {ip} contain SQL injection patterns"))
    return alerts

def detect_scanning(web_events):
    by_ip = defaultdict(list)
    for e in web_events:
        if e["status"] == 404:
            by_ip[e["src_ip"]].append((datetime.fromisoformat(e["timestamp"]), e["host"]))
    alerts = []
    window = timedelta(seconds=SCAN_WINDOW_SECONDS)
    for ip, items in by_ip.items():
        times = sorted(t for t, _ in items)
        left, best = 0, None
        for right in range(len(times)):
            while times[right] - times[left] > window:
                left += 1
            if right - left + 1 >= SCAN_404_THRESHOLD:
                if best is None or right - left > best[1] - best[0]:
                    best = (left, right)
        if best:
            chunk = times[best[0]:best[1] + 1]
            alerts.append(_alert("Web Directory Scanning", "T1595", ip, items[0][1], chunk,
                                 f"{len(chunk)} 'page not found' errors for {ip} within {SCAN_WINDOW_SECONDS}s (hunting for hidden pages)"))
    return alerts

def detect(web_events):
    return detect_sql_injection(web_events) + detect_scanning(web_events)
