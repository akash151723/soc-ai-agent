"""SQLite storage for normalized events and alerts."""
import sqlite3

DB_PATH = "soc.db"

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_conn() as c:
        c.executescript("""
        DROP TABLE IF EXISTS events;
        DROP TABLE IF EXISTS alerts;
        CREATE TABLE events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT, source TEXT, host TEXT, user TEXT,
            src_ip TEXT, event_type TEXT, path TEXT, status INTEGER, user_agent TEXT, raw TEXT
        );
        CREATE TABLE alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_name TEXT, mitre_id TEXT, severity TEXT,
            src_ip TEXT, host TEXT, first_seen TEXT, last_seen TEXT,
            event_count INTEGER, description TEXT
        );
        """)

def insert_events(events):
    for e in events:
        e.setdefault("path", "")
        e.setdefault("status", 0)
        e.setdefault("user_agent", "")
    with get_conn() as c:
        c.executemany(
            "INSERT INTO events (timestamp, source, host, user, src_ip, event_type, path, status, user_agent, raw) "
            "VALUES (:timestamp, :source, :host, :user, :src_ip, :event_type, :path, :status, :user_agent, :raw)",
            events,
        )

def insert_alert(a):
    with get_conn() as c:
        c.execute(
            "INSERT INTO alerts (rule_name, mitre_id, severity, src_ip, host, first_seen, last_seen, event_count, description) "
            "VALUES (:rule_name, :mitre_id, :severity, :src_ip, :host, :first_seen, :last_seen, :event_count, :description)",
            a,
        )

def fetch_events(event_type=None):
    q, args = "SELECT * FROM events", ()
    if event_type:
        q, args = q + " WHERE event_type = ?", (event_type,)
    with get_conn() as c:
        return [dict(r) for r in c.execute(q + " ORDER BY timestamp", args)]

def fetch_alerts():
    with get_conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM alerts ORDER BY first_seen")]
