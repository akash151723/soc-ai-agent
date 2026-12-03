"""Generates a realistic fake Linux auth.log with an SSH brute-force attack."""
import random
import sys
from datetime import datetime, timedelta

random.seed(42)
HOST = "web-server-01"
# optional: python data/generate_sample_logs.py 1   -> shifts all logs one day later
DAY_SHIFT = int(sys.argv[1]) if len(sys.argv) > 1 else 0
start = datetime(2026, 11, 5, 9, 0, 0) + timedelta(days=DAY_SHIFT)
lines = []

def ts(t):
    return t.strftime("%b %e %H:%M:%S")  # syslog style: "Nov  5 09:00:00"

def add(t, msg):
    lines.append((t, f"{ts(t)} {HOST} sshd[{random.randint(1000, 9999)}]: {msg}"))

# 1) Normal activity: legit users logging in
for i in range(15):
    t = start + timedelta(minutes=random.randint(0, 180))
    user = random.choice(["alice", "bob", "deploy"])
    ip = random.choice(["10.0.0.5", "10.0.0.8", "10.0.0.12"])
    add(t, f"Accepted password for {user} from {ip} port {random.randint(40000, 60000)} ssh2")

# 2) A user mistyping a password twice (should NOT alert)
t = start + timedelta(minutes=30)
for i in range(2):
    add(t + timedelta(seconds=i * 10), "Failed password for bob from 10.0.0.8 port 51000 ssh2")

# 3) ATTACK: brute force from one external IP, then a successful login
attacker = "203.0.113.77"
t = start + timedelta(hours=2, minutes=10)
for i in range(25):
    user = random.choice(["root", "admin", "ubuntu", "test", "oracle"])
    kind = "invalid user " if user in ("admin", "test", "oracle") else ""
    add(t + timedelta(seconds=i * 3), f"Failed password for {kind}{user} from {attacker} port {random.randint(30000, 60000)} ssh2")
add(t + timedelta(seconds=80), f"Accepted password for root from {attacker} port 44123 ssh2")

lines.sort(key=lambda x: x[0])
with open("data/auth.log", "w") as f:
    f.write("\n".join(l for _, l in lines) + "\n")
print(f"Wrote {len(lines)} log lines to data/auth.log")
