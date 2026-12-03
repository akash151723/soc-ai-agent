"""Adds RAG (knowledge retrieval) to the SOC AI Agent project.

Run this from INSIDE your project folder (the one that contains main.py):
    python add_rag.py
It creates the knowledge/ folder and updates agent/agent.py, agent/rag.py, main.py and dashboard.py.
"""
import os

if not os.path.exists("main.py") or not os.path.isdir("agent"):
    raise SystemExit("Run this inside the project folder that contains main.py (use cd soc-ai-agent first).")

FILES = {}
FILES['agent/agent.py'] = r'''"""The AI agent: investigates an alert, decides what to do, and (with approval) acts."""
from app import db
from agent import llm, rag
from agent.playbooks import PLAYBOOKS
from agent.tools import TOOLS, NEEDS_APPROVAL

def gather_context(alert):
    """Step 1 - investigate: pull everything we know about this attacker IP."""
    events = [e for e in db.fetch_events() if e["src_ip"] == alert["src_ip"]]
    failed = [e for e in events if e["event_type"] == "ssh_login_failed"]
    ok = [e for e in events if e["event_type"] == "ssh_login_success"]
    web = [e for e in events if e["event_type"] == "web_request"]
    return {
        "web_requests": len(web),
        "web_paths_sample": [e["path"] for e in web][:5],
        "failed_logins": len(failed),
        "accounts_tried": sorted({e["user"] for e in failed}),
        "successful_logins": [e["user"] for e in ok],
    }

def knowledge_query(alert, ctx):
    """Turn the alert into a search query for the knowledge base."""
    parts = [alert["rule_name"], alert["mitre_id"], alert["description"]]
    if ctx["successful_logins"]:
        parts.append("successful login compromised account")
    if ctx["web_requests"] and ctx["failed_logins"]:
        parts.append("multi stage attack")
    return " ".join(parts)

def build_prompt(alert, ctx, playbook, docs):
    allowed = ", ".join(TOOLS)
    knowledge = "\n\n".join(f"[{d['source']} / {d['section']}]\n{d['text'][:700]}" for d in docs)
    return f"""You are a SOC analyst assistant. Analyse this security alert.
Use the KNOWLEDGE section below as your source of facts and mention which source file you relied on.

KNOWLEDGE:
{knowledge}

ALERT: {alert['rule_name']} (MITRE {alert['mitre_id']}), severity {alert['severity']}, score {alert['score']}/100
DETAILS: {alert['description']}
CONTEXT: {ctx}
SCORE REASONS: {alert['reasons']}
PLAYBOOK: {playbook['name']} - {playbook['explain']}

Reply ONLY with JSON in this exact shape:
{{"summary": "2-3 simple sentences explaining what happened",
  "attack_type": "name of the attack",
  "confidence": "low|medium|high",
  "actions": [{{"tool": "one of: {allowed}", "reason": "why"}}]}}"""

def backup_analysis(alert, ctx, playbook):
    """Used when no AI model is running. Follows the playbook directly."""
    seen = []
    if ctx["web_requests"]:
        seen.append(f"{ctx['web_requests']} web requests")
    if ctx["failed_logins"]:
        seen.append(f"{ctx['failed_logins']} failed SSH logins")
    text = f"{playbook['explain']} We saw {' and '.join(seen) or 'suspicious activity'} from {alert['src_ip']}"
    if ctx["successful_logins"]:
        text += f", and it logged in as {', '.join(set(ctx['successful_logins']))}."
    return {
        "summary": text,
        "attack_type": playbook["name"],
        "confidence": "high",
        "actions": [{"tool": t, "reason": r} for t, r in playbook["actions"]],
    }

def analyze(alert, use_llm=True):
    ctx = gather_context(alert)
    playbook = PLAYBOOKS.get(alert["mitre_id"], PLAYBOOKS["T1110"])
    docs = rag.search(knowledge_query(alert, ctx), k=3)
    result = llm.ask_json(build_prompt(alert, ctx, playbook, docs)) if use_llm else None
    source = "AI model"
    if not isinstance(result, dict) or "actions" not in result:
        result, source = backup_analysis(alert, ctx, playbook), "backup playbook logic"
    # Safety: keep only tools we actually allow
    result["actions"] = [a for a in result["actions"]
                         if isinstance(a, dict) and a.get("tool") in TOOLS]
    # Merge: playbook actions are always included, AI suggestions are added on top
    ai_actions = {a["tool"]: a for a in result["actions"]}
    merged = [ai_actions.pop(t, {"tool": t, "reason": r + " (from playbook)"})
              for t, r in playbook["actions"]]
    result["actions"] = merged + list(ai_actions.values())
    result["sources"] = [{"source": d["source"], "section": d["section"], "score": d["score"]} for d in docs]
    result["source"], result["context"] = source, ctx
    return result

def _arguments(tool, alert, ctx):
    """The agent fills in the arguments itself, so a wrong AI answer cannot block the wrong IP."""
    user = (ctx["successful_logins"] or ["unknown"])[0]
    return {
        "lookup_ip_reputation": {"ip": alert["src_ip"]},
        "block_ip": {"ip": alert["src_ip"]},
        "disable_user": {"user": user},
        "force_password_reset": {"user": user},
        "create_ticket": {"title": f"{alert['rule_name']} from {alert['src_ip']}",
                          "severity": alert["severity"]},
    }[tool]

def respond(alert, analysis, auto_approve=False):
    for a in analysis["actions"]:
        tool = a["tool"]
        if tool in ("disable_user", "force_password_reset") and not analysis["context"]["successful_logins"]:
            continue    # no compromised account, nothing to lock
        print(f"   -> {tool}: {a.get('reason', '')}")
        if tool in NEEDS_APPROVAL and not auto_approve:
            if input("      Approve this action? (y/n): ").strip().lower() != "y":
                print("      Skipped by human.")
                continue
        print("      " + TOOLS[tool](**_arguments(tool, alert, analysis["context"])))
'''
FILES['agent/rag.py'] = r'''"""RAG, version 1: find the most relevant pieces of security knowledge for an alert.

How it works (simple version, no installs):
  1. Read every .md file in the knowledge/ folder and cut it into chunks (one chunk per '##' section).
  2. Turn each chunk into a bag of words.
  3. Score chunks against the alert with BM25 (a classic search formula) and return the best ones.
Later we can replace step 2-3 with embeddings and a vector database (ChromaDB) for meaning-based search.
"""
import math
import os
import re
from collections import Counter

KB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "knowledge")
STOP = {"the", "a", "an", "and", "or", "of", "to", "in", "on", "is", "are", "was", "it", "as", "at", "by",
        "for", "with", "from", "that", "this", "be", "can", "may", "if", "then", "so", "such", "not", "no"}

def tokenize(text):
    return [w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOP and len(w) > 1]

class KnowledgeBase:
    def __init__(self, folder=KB_DIR):
        self.chunks = []
        for name in sorted(os.listdir(folder)):
            if not name.endswith(".md"):
                continue
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                text = f.read()
            title = text.splitlines()[0].lstrip("# ").strip()
            for part in re.split(r"\n(?=## )", text)[1:]:
                section = part.splitlines()[0].lstrip("# ").strip()
                body = "\n".join(part.splitlines()[1:]).strip()
                tokens = tokenize(f"{title} {section} {body}")
                self.chunks.append({"source": name, "title": title, "section": section,
                                    "text": body, "tf": Counter(tokens), "len": len(tokens)})
        n = len(self.chunks)
        df = Counter(t for c in self.chunks for t in c["tf"])
        self.idf = {t: math.log(1 + (n - d + 0.5) / (d + 0.5)) for t, d in df.items()}
        self.avg_len = sum(c["len"] for c in self.chunks) / max(n, 1)

    def search(self, query, k=3):
        q = tokenize(query)
        k1, b = 1.5, 0.75
        scored = []
        for c in self.chunks:
            score = 0.0
            for t in q:
                f = c["tf"].get(t, 0)
                if f:
                    score += self.idf[t] * f * (k1 + 1) / (f + k1 * (1 - b + b * c["len"] / self.avg_len))
            if score > 0:
                scored.append((score, c))
        scored.sort(key=lambda x: -x[0])
        return [{"source": c["source"], "title": c["title"], "section": c["section"],
                 "text": c["text"], "score": round(s, 2)} for s, c in scored[:k]]

_kb = None

def search(query, k=3):
    global _kb
    if _kb is None:
        _kb = KnowledgeBase()
    return _kb.search(query, k)
'''
FILES['main.py'] = r'''"""Full pipeline: logs -> parse -> store -> detect -> correlate -> score -> AI agent -> response.

Run:
    python main.py              (asks you to approve dangerous actions)
    python main.py --yes        (approves automatically, for demos)
    python main.py --no-llm     (skip the AI model, use backup playbook logic)
"""
import argparse
from parsers import auth_parser, nginx_parser
from app import db
from app.severity import score_alert
from rules import brute_force, compromise, web_attacks, multistage
from agent import agent

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--yes", action="store_true", help="auto-approve actions")
    p.add_argument("--no-llm", action="store_true", help="do not call the AI model")
    args = p.parse_args()

    db.init_db()
    events = auth_parser.parse_file("data/auth.log") + nginx_parser.parse_file("data/access.log")
    db.insert_events(events)
    print(f"[1] Parsed and stored {len(events)} events")

    failed = db.fetch_events("ssh_login_failed")
    successes = db.fetch_events("ssh_login_success")
    web = db.fetch_events("web_request")

    ssh_alerts = brute_force.detect(failed)
    web_alerts = web_attacks.detect(web)
    alerts = ssh_alerts + web_alerts
    alerts += compromise.detect(ssh_alerts, successes)
    alerts += multistage.detect(web_alerts, ssh_alerts)
    for a in alerts:
        score_alert(a)
        db.insert_alert(a)
    print(f"[2] {len(alerts)} alert(s) raised and scored\n")

    for a in alerts:
        print("=" * 70)
        print(f"[{a['severity']}] score {a['score']}/100 - {a['rule_name']} ({a['mitre_id']})")
        print(f"    {a['description']}")
        analysis = agent.analyze(a, use_llm=not args.no_llm)
        print(f"\n  AGENT ANALYSIS (by {analysis['source']}):")
        print(f"    Attack : {analysis['attack_type']}  (confidence: {analysis['confidence']})")
        print(f"    Summary: {analysis['summary']}")
        print("\n  KNOWLEDGE USED (RAG):")
        for d in analysis["sources"]:
            print(f"    - {d['source']} / {d['section']}  (relevance {d['score']})")
        print("\n  AGENT RESPONSE:")
        agent.respond(a, analysis, auto_approve=args.yes)
        print()

if __name__ == "__main__":
    main()
'''
FILES['dashboard.py'] = r'''"""Builds dashboard.html: a web page showing alerts, scores, timeline and the agent's recommendations.

Run:
    python dashboard.py            (fast: uses the backup playbook logic)
    python dashboard.py --llm      (uses the real AI model, slower)
"""
import argparse
import html
import os
import webbrowser
from datetime import datetime

from parsers import auth_parser, nginx_parser
from app import db
from app.severity import score_alert
from rules import brute_force, compromise, web_attacks, multistage
from agent import agent
from agent.tools import NEEDS_APPROVAL

CSS = """
:root { --bg:#f6f7f9; --card:#ffffff; --text:#1c2330; --muted:#667085; --line:#e3e6ec;
        --crit:#d92d20; --high:#f79009; --med:#eab308; --low:#12b76a; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#0f141b; --card:#171e28; --text:#e8ecf3; --muted:#9aa6b8; --line:#2a3342; }
}
* { box-sizing: border-box; }
body { margin:0; padding:24px; background:var(--bg); color:var(--text);
       font-family: Segoe UI, Arial, sans-serif; line-height:1.5; }
.wrap { max-width: 980px; margin: 0 auto; }
h1 { margin:0 0 4px; font-size:26px; }
.sub { color:var(--muted); margin-bottom:22px; }
.stats { display:grid; grid-template-columns: repeat(auto-fit, minmax(150px,1fr)); gap:12px; margin-bottom:24px; }
.stat { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:14px 16px; }
.stat b { display:block; font-size:28px; }
.stat span { color:var(--muted); font-size:13px; }
h2 { font-size:18px; margin:28px 0 10px; }
.timeline { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:8px 16px; }
.t-row { display:flex; gap:12px; align-items:center; padding:9px 0; border-bottom:1px solid var(--line); }
.t-row:last-child { border-bottom:none; }
.t-time { color:var(--muted); font-size:13px; width:70px; flex-shrink:0; }
.dot { width:10px; height:10px; border-radius:50%; flex-shrink:0; }
.card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:16px 18px; margin-bottom:14px; }
.top { display:flex; justify-content:space-between; gap:10px; flex-wrap:wrap; align-items:center; }
.title { font-weight:600; font-size:16px; }
.badge { color:#fff; border-radius:999px; padding:2px 11px; font-size:12px; font-weight:600; }
.meta { color:var(--muted); font-size:13px; margin:4px 0 10px; }
.bar { height:8px; background:var(--line); border-radius:6px; overflow:hidden; margin:6px 0 4px; }
.bar i { display:block; height:100%; }
.label { font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; margin:12px 0 4px; }
ul { margin:4px 0 0; padding-left:20px; }
li { margin:2px 0; }
.tool { font-family: Consolas, monospace; background:var(--bg); border:1px solid var(--line);
        border-radius:5px; padding:0 6px; font-size:13px; }
.gate { color:var(--high); font-size:12px; font-weight:600; }
"""

COLORS = {"CRITICAL": "var(--crit)", "HIGH": "var(--high)", "MEDIUM": "var(--med)", "LOW": "var(--low)"}
RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

def e(text):
    return html.escape(str(text))

def card(a, analysis):
    color = COLORS[a["severity"]]
    reasons = "".join(f"<li>{e(r)}</li>" for r in a["reasons"])
    actions = ""
    for act in analysis["actions"]:
        if act["tool"] in ("disable_user", "force_password_reset") and not analysis["context"]["successful_logins"]:
            continue
        gate = ' <span class="gate">needs human approval</span>' if act["tool"] in NEEDS_APPROVAL else ""
        actions += f'<li><span class="tool">{e(act["tool"])}</span>{gate} - {e(act.get("reason", ""))}</li>'
    sources = "".join(f'<li><span class="tool">{e(s["source"])}</span> {e(s["section"])}'
                      f' <span style="color:var(--muted)">(relevance {s["score"]})</span></li>'
                      for s in analysis["sources"])
    return f"""
    <div class="card">
      <div class="top">
        <div class="title">{e(a['rule_name'])}</div>
        <span class="badge" style="background:{color}">{e(a['severity'])} &middot; {a['score']}/100</span>
      </div>
      <div class="meta">MITRE {e(a['mitre_id'])} &middot; attacker {e(a['src_ip'])} &middot; host {e(a['host'])}
        &middot; {e(a['first_seen'][11:19])} to {e(a['last_seen'][11:19])}</div>
      <div>{e(a['description'])}</div>
      <div class="bar"><i style="width:{a['score']}%; background:{color}"></i></div>
      <div class="label">Why this score</div><ul>{reasons}</ul>
      <div class="label">Agent analysis (by {e(analysis['source'])})</div>
      <div>{e(analysis['summary'])}</div>
      <div class="label">Knowledge retrieved (RAG)</div><ul>{sources}</ul>
      <div class="label">Recommended response</div><ul>{actions}</ul>
    </div>"""

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--llm", action="store_true", help="use the real AI model (slower)")
    p.add_argument("--no-open", action="store_true", help="do not open the browser")
    args = p.parse_args()

    # Same pipeline as main.py
    db.init_db()
    ssh_events = auth_parser.parse_file("data/auth.log")
    web_events = nginx_parser.parse_file("data/access.log")
    db.insert_events(ssh_events + web_events)

    ssh_alerts = brute_force.detect(db.fetch_events("ssh_login_failed"))
    web_alerts = web_attacks.detect(db.fetch_events("web_request"))
    alerts = ssh_alerts + web_alerts
    alerts += compromise.detect(ssh_alerts, db.fetch_events("ssh_login_success"))
    alerts += multistage.detect(web_alerts, ssh_alerts)
    for a in alerts:
        score_alert(a)
        db.insert_alert(a)

    results = [(a, agent.analyze(a, use_llm=args.llm)) for a in alerts]
    results.sort(key=lambda r: (RANK[r[0]["severity"]], -r[0]["score"]))

    critical = sum(1 for a in alerts if a["severity"] == "CRITICAL")
    attackers = len({a["src_ip"] for a in alerts})
    timeline = "".join(
        f'<div class="t-row"><div class="t-time">{e(a["first_seen"][11:19])}</div>'
        f'<div class="dot" style="background:{COLORS[a["severity"]]}"></div>'
        f'<div><b>{e(a["rule_name"])}</b> <span style="color:var(--muted)">from {e(a["src_ip"])}</span></div></div>'
        for a in sorted(alerts, key=lambda x: x["first_seen"]))
    source = results[0][1]["source"] if results else "n/a"

    page = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SOC AI Agent Dashboard</title><style>{CSS}</style></head><body><div class="wrap">
<h1>SOC AI Agent Dashboard</h1>
<div class="sub">Generated {datetime.now().strftime('%d %b %Y, %H:%M')} &middot; analysis by {e(source)}</div>
<div class="stats">
  <div class="stat"><b>{len(ssh_events) + len(web_events)}</b><span>events analysed</span></div>
  <div class="stat"><b>{len(alerts)}</b><span>alerts raised</span></div>
  <div class="stat"><b style="color:var(--crit)">{critical}</b><span>critical alerts</span></div>
  <div class="stat"><b>{attackers}</b><span>attacker IPs</span></div>
</div>
<h2>Attack timeline</h2><div class="timeline">{timeline}</div>
<h2>Alerts (most dangerous first)</h2>
{''.join(card(a, an) for a, an in results)}
</div></body></html>"""

    with open("dashboard.html", "w", encoding="utf-8") as f:
        f.write(page)
    print("Created dashboard.html")
    if not args.no_open:
        webbrowser.open("file://" + os.path.abspath("dashboard.html"))

if __name__ == "__main__":
    main()
'''
FILES['knowledge/containment_basics.md'] = r'''# Incident containment basics
mitre: general

## Order of response
First contain, then investigate, then recover. Stop the attacker from reaching your systems by blocking the source IP. Protect accounts by disabling compromised ones and resetting credentials. Preserve evidence by keeping the logs. Record every action taken and who approved it.

## Human approval
Actions that block traffic, disable accounts or reset passwords can disrupt real users, so a person should approve them. Blocking the wrong IP or locking the wrong account can cause an outage. Lookups and ticket creation are safe to automate.

## Severity guidance
Critical means an attacker has likely gained access and needs immediate action. High means an active attack is under way but access is not confirmed. Medium and low are suspicious activity to watch and tune.
'''
FILES['knowledge/multi_stage_attack.md'] = r'''# Multi-stage attack (kill chain correlation)
mitre: T1595 T1190 T1110

## What it is
A planned attack moves through stages: reconnaissance, exploitation, then gaining access. When one source IP scans a website, attempts SQL injection, and then brute forces SSH, the separate alerts are connected steps of the same intrusion. Correlating them shows intent and makes the incident far more serious than any single alert.

## How it appears in logs
The same source IP appears in web scanning alerts, SQL injection alerts and SSH brute force alerts, in time order. The attacker may succeed on one path after failing on another.

## Recommended response
Treat as a critical incident. Block the attacker IP on every service immediately. Check every system the IP touched for successful access. Lock any account the attacker logged in to and force password resets. Preserve logs as evidence. Notify the incident response lead and review the whole path the attacker took.

## False positives
Very rare. An authorised penetration test follows the same pattern, so confirm whether a test is scheduled before treating it as a real attack, but contain first if there is any doubt.
'''
FILES['knowledge/ssh_hardening.md'] = r'''# SSH hardening
mitre: T1110 T1078

## Prevention
Disable password login for SSH and use key based authentication. Disable direct root login. Enforce multi-factor authentication where possible. Limit which IPs can reach SSH using a firewall or VPN. Use tools such as fail2ban to block IPs after repeated failures. Keep the SSH service updated.

## After a brute force incident
Check the authentication log for accepted logins from the attacking IP. Review authorised keys for unknown entries. Check for new users and scheduled tasks added by the attacker.
'''
FILES['knowledge/t1078_valid_accounts.md'] = r'''# T1078 Valid Accounts
mitre: T1078

## What it is
Attackers who obtain real credentials, for example by brute force, phishing or buying leaked passwords, log in as a normal user. This lets them blend in with legitimate activity and keep access for a long time. Privileged accounts such as root or administrator are especially valuable.

## How it appears in logs
A successful login from an unfamiliar external IP, especially right after many failed logins from the same IP. A login to a privileged account such as root from the internet. Logins at unusual hours or from unusual countries.

## Recommended response
Treat the account as compromised. Disable or lock the account at once. Force a password reset and revoke active sessions and keys. Block the source IP. Review what the account did after the login, such as new users, new keys, changed files and outgoing connections. Open a critical incident.

## False positives
A legitimate user travelling or using a new VPN can log in from a new IP. Confirm with the account owner before closing the incident, but disable first if the login followed a brute force burst.
'''
FILES['knowledge/t1110_brute_force.md'] = r'''# T1110 Brute Force
mitre: T1110

## What it is
Brute force is when an attacker guesses passwords again and again until one works. Automated tools try thousands of username and password pairs against services such as SSH, RDP and web logins. Password spraying is a variant that tries one common password across many accounts to avoid lockouts.

## How it appears in logs
Many "Failed password" lines for SSH from one source IP in a short time. Often many different usernames, including invalid users such as admin, test and oracle. A burst of failures followed by one "Accepted password" from the same IP means the guessing probably succeeded.

## Recommended response
Block the attacking IP at the firewall. Check whether any login from that IP succeeded and if so treat the account as compromised. Enforce account lockout or rate limiting. Require multi-factor authentication and disable password login for SSH in favour of keys. Open a ticket to record the incident.

## False positives
A real user who mistypes a password two or three times is not an attack. A single failure burst from an internal IP may be a misconfigured script or a forgotten password. Check the source IP and the number of different accounts tried before escalating.
'''
FILES['knowledge/t1190_sql_injection.md'] = r'''# T1190 Exploit Public-Facing Application (SQL injection)
mitre: T1190

## What it is
Attackers exploit weaknesses in internet-facing applications. SQL injection is a common example. The attacker places database commands inside a web request, such as UNION SELECT, OR 1=1, a comment marker or DROP TABLE, so that the application runs them against its database. This can leak usernames and passwords, change data or destroy tables.

## How it appears in logs
Web requests where the URL contains SQL keywords such as union select, or 1=1, sleep(, information_schema or drop table, often URL-encoded. Server error status codes such as 500 after these requests. Automated tools identify themselves in the user agent, for example sqlmap.

## Recommended response
Block the attacking IP at the firewall or web application firewall. Ask developers to check the affected page and fix it with parameterised queries and input validation. Review database and application logs for signs that data was read or changed. Rotate database credentials if there is any sign of success. Open a ticket for the development team.

## False positives
Security scanners run by your own team can look the same, so check whether the source IP is an approved scanner. A blog post or search query that happens to contain the word select is usually harmless, which is why the rule needs several matching requests.
'''
FILES['knowledge/t1595_active_scanning.md'] = r'''# T1595 Active Scanning
mitre: T1595

## What it is
Before attacking, adversaries probe a target to learn what is exposed. Web scanning tools request many guessed paths such as admin, wp-login.php, .env, backup.zip and .git/config to find hidden pages, backups and vulnerable software. This is reconnaissance, the first step of many attacks.

## How it appears in logs
A large number of requests from one IP in a short time, most returning 404 not found. Paths that normal visitors never request. User agents of scanning tools such as Nikto, gobuster or dirbuster.

## Recommended response
Block or rate limit the scanning IP. Check that none of the guessed paths exist and are exposed, especially configuration files, backups and admin panels. Remove or protect anything the scanner could have found. Watch for follow-up attacks from the same IP, because scanning often comes before exploitation. Record the activity in a ticket.

## False positives
Search engine crawlers and uptime monitors can generate many 404 responses. A normal visitor following two broken links is not scanning. Look at the rate and at how unusual the requested paths are.
'''
FILES['knowledge/web_app_hardening.md'] = r'''# Web application hardening
mitre: T1190 T1595

## Prevention
Use parameterised queries instead of building SQL from user input. Validate and limit all input. Run a web application firewall to block common attack patterns. Keep the application and its libraries patched. Remove unused admin pages, backups and configuration files from the web root. Return generic error pages and never show database errors to visitors. Rate limit repeated requests from one IP.
'''

for path, content in FILES.items():
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    print("updated", path)

print()
print("DONE. RAG added. Now run:  python main.py --no-llm --yes")