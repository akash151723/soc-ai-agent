"""Builds dashboard.html: a web page showing alerts, scores, timeline and the agent's recommendations.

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
from agent import agent, memory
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
      <div class="label">Case memory</div><div>{e(memory.describe(a["history"]))}</div>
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
        a["history"] = memory.recall(a)
        score_alert(a, prior=a["history"]["count"])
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
