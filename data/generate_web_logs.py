"""Generates a fake nginx web server log: normal visitors + one attacker who scans, then tries SQL injection."""
import random
import sys
from datetime import datetime, timedelta

random.seed(7)
HOST_IPS = ["10.0.0.5", "10.0.0.8", "198.51.100.20", "198.51.100.44"]
PAGES = ["/", "/products", "/about", "/contact", "/products?id=3", "/login"]
lines = []

def add(t, ip, path, status, agent="Mozilla/5.0 (Windows NT 10.0)"):
    stamp = t.strftime("%d/%b/%Y:%H:%M:%S +0000")
    lines.append((t, f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} {random.randint(200, 5000)} "-" "{agent}"'))

# optional: python data/generate_sample_logs.py 1   -> shifts all logs one day later
DAY_SHIFT = int(sys.argv[1]) if len(sys.argv) > 1 else 0
start = datetime(2026, 11, 5, 9, 0, 0) + timedelta(days=DAY_SHIFT)

# 1) Normal visitors
for _ in range(60):
    add(start + timedelta(minutes=random.randint(0, 240), seconds=random.randint(0, 59)),
        random.choice(HOST_IPS), random.choice(PAGES), 200)

# 2) One normal visitor hits two broken links (should NOT alert)
add(start + timedelta(minutes=50), "198.51.100.20", "/old-page", 404)
add(start + timedelta(minutes=51), "198.51.100.20", "/old-image.png", 404)

# 3) ATTACKER step 1: scanning for hidden pages (lots of 404s)
attacker = "203.0.113.77"
t = start + timedelta(hours=1, minutes=30)
hidden = ["/admin", "/wp-login.php", "/.env", "/backup.zip", "/phpmyadmin", "/config.php", "/.git/config",
          "/admin/login", "/db.sql", "/server-status", "/test", "/old", "/upload", "/shell.php", "/api/v1/users",
          "/login.php", "/dashboard", "/panel", "/console", "/setup.php", "/wp-admin", "/cgi-bin/test"]
for i, p in enumerate(hidden):
    add(t + timedelta(seconds=i * 2), attacker, p, 404, "Nikto/2.5")

# 4) ATTACKER step 2: SQL injection attempts
t = start + timedelta(hours=1, minutes=35)
sqli = ["/products?id=1%27%20OR%20%271%27%3D%271",
        "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users--",
        "/login?user=admin%27--",
        "/products?id=1;%20DROP%20TABLE%20users",
        "/products?id=1%20AND%20SLEEP(5)",
        "/products?id=1%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables"]
for i, p in enumerate(sqli):
    add(t + timedelta(seconds=i * 5), attacker, p, 500, "sqlmap/1.7")

lines.sort(key=lambda x: x[0])
with open("data/access.log", "w") as f:
    f.write("\n".join(l for _, l in lines) + "\n")
print(f"Wrote {len(lines)} log lines to data/access.log")
