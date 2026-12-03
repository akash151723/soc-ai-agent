"""Case memory: remembers past incidents and what was done about them.
Stored in data/memory.db, which survives between runs (unlike soc.db, which is rebuilt each run)."""
import json
import os
import sqlite3
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "memory.db")

def _conn():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS cases (
        id INTEGER PRIMARY KEY AUTOINCREMENT, saved_at TEXT, src_ip TEXT, rule_name TEXT,
        mitre_id TEXT, severity TEXT, score INTEGER, first_seen TEXT, summary TEXT, actions TEXT,
        UNIQUE (src_ip, rule_name, first_seen))""")
    return c

def recall(alert, limit=3):
    """Find incidents from the same IP on an EARLIER DAY (so re-running the same logs is not a 'repeat')."""
    args = (alert["src_ip"], alert["first_seen"][:10])
    where = "src_ip = ? AND substr(first_seen, 1, 10) < ?"
    with _conn() as c:
        total = c.execute(f"SELECT COUNT(*) FROM cases WHERE {where}", args).fetchone()[0]
        rows = c.execute(f"SELECT * FROM cases WHERE {where} ORDER BY first_seen DESC LIMIT ?",
                         args + (limit,)).fetchall()
    recent = [{"first_seen": r["first_seen"], "rule_name": r["rule_name"], "severity": r["severity"],
               "score": r["score"], "actions": json.loads(r["actions"])} for r in rows]
    return {"count": total, "recent": recent}

def store(alert, analysis, actions):
    """Save this incident and what the agent / human did. Same incident saved twice = updated, not duplicated."""
    with _conn() as c:
        c.execute("INSERT OR REPLACE INTO cases (saved_at, src_ip, rule_name, mitre_id, severity, score, "
                  "first_seen, summary, actions) VALUES (?,?,?,?,?,?,?,?,?)",
                  (datetime.now().isoformat(timespec="seconds"), alert["src_ip"], alert["rule_name"],
                   alert["mitre_id"], alert["severity"], alert["score"], alert["first_seen"],
                   analysis["summary"], json.dumps(actions)))

def reset():
    with _conn() as c:
        c.execute("DELETE FROM cases")

def describe(history):
    """One plain sentence about the history, used in the AI prompt, the console and the dashboard."""
    if not history["count"]:
        return "No earlier incidents from this IP."
    last = history["recent"][0]
    key = [f"{a['tool']} {a['status']}" for a in last["actions"] if a["tool"] in ("block_ip", "disable_user")]
    return (f"This IP caused {history['count']} earlier incident(s). Most recent: {last['rule_name']} "
            f"({last['severity']}) on {last['first_seen'][:10]}; actions then: {', '.join(key) or 'none recorded'}.")
