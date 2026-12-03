"""Parses Linux auth.log (sshd) lines into the common event schema."""
import re
from datetime import datetime

# Common schema every parser must output:
# timestamp, source, host, user, src_ip, event_type, raw

LINE_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>[\d:]{8})\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)
FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port \d+"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+) port \d+"
)

def parse_line(line, year=2026):
    """Returns an event dict, or None if the line isn't one we understand."""
    m = LINE_RE.match(line.strip())
    if not m:
        return None
    msg = m.group("msg")

    f = FAILED_RE.search(msg)
    if f:
        event_type = "ssh_login_failed"
    else:
        f = ACCEPTED_RE.search(msg)
        if not f:
            return None
        event_type = "ssh_login_success"

    ts = datetime.strptime(f"{year} {m['month']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
    return {
        "timestamp": ts.isoformat(),
        "source": "linux_auth",
        "host": m.group("host"),
        "user": f.group("user"),
        "src_ip": f.group("ip"),
        "event_type": event_type,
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
