"""Parses nginx/Apache access log lines into the common event schema."""
import re
from datetime import datetime

LINE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) \S+ "[^"]*" "(?P<agent>[^"]*)"'
)

def parse_line(line, host="web-server-01"):
    m = LINE_RE.match(line.strip())
    if not m:
        return None
    when = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
    return {
        "timestamp": when.isoformat(),
        "source": "nginx",
        "host": host,
        "user": "",
        "src_ip": m["ip"],
        "event_type": "web_request",
        "path": m["path"],
        "status": int(m["status"]),
        "user_agent": m["agent"],
        "raw": line.strip(),
    }

def parse_file(path):
    events = []
    with open(path) as fh:
        for line in fh:
            ev = parse_line(line)
            if ev:
                events.append(ev)
    return events
