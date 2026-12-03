"""Evaluation: how good is the system, in numbers?

It builds small test situations (scenarios) where we KNOW the right answer, runs the real
pipeline on each one, and compares what the system said with what it should have said.

Run:
    python evaluate.py            (fast, no AI model needed)
    python evaluate.py --llm      (also measures the AI model on its own, slower)
It also writes docs/EVALUATION.md, a report you can show on GitHub.
"""
import argparse
import gc
import os
from datetime import datetime, timedelta

from app import db
from app.severity import score_alert
from parsers import auth_parser, nginx_parser
from rules import brute_force, compromise, web_attacks, multistage
from agent import agent, llm, rag
from agent.playbooks import PLAYBOOKS

BASE = datetime(2026, 11, 5, 10, 0, 0)
ATTACKER = "203.0.113.9"
LEVEL = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

# ---------- helpers that write fake log lines ----------
def ssh_fail(t, ip, user="root"):
    return f"{t.strftime('%b')} {t.day:2d} {t.strftime('%H:%M:%S')} web-server-01 sshd[1234]: Failed password for {user} from {ip} port 40000 ssh2"

def ssh_ok(t, ip, user="root"):
    return f"{t.strftime('%b')} {t.day:2d} {t.strftime('%H:%M:%S')} web-server-01 sshd[1234]: Accepted password for {user} from {ip} port 40001 ssh2"

def web(t, ip, path, status=200, agent_name="Mozilla/5.0"):
    return f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET {path} HTTP/1.1" {status} 512 "-" "{agent_name}"'

def normal_traffic():
    ssh = [ssh_ok(BASE + timedelta(minutes=i * 7), "10.0.0.5", "alice") for i in range(10)]
    pages = ["/", "/about", "/products", "/contact", "/login"]
    w = [web(BASE + timedelta(minutes=i, seconds=5), f"198.51.100.{20 + i % 4}", pages[i % 5]) for i in range(40)]
    return ssh, w

def brute(n=25, step=3, start=60, ip=ATTACKER):
    return [ssh_fail(BASE + timedelta(minutes=start, seconds=i * step), ip, ["root", "admin", "test"][i % 3]) for i in range(n)]

def sqli():
    paths = ["/products?id=1%27%20OR%20%271%27%3D%271",
             "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users--",
             "/login?user=admin%27--", "/products?id=1;%20DROP%20TABLE%20users",
             "/products?id=1%20AND%20SLEEP(5)", "/products?id=1%20UNION%20SELECT%20x%20FROM%20information_schema.tables"]
    return [web(BASE + timedelta(minutes=35, seconds=i * 5), ATTACKER, p, 500, "sqlmap/1.7") for i, p in enumerate(paths)]

def scan(n=25):
    return [web(BASE + timedelta(minutes=30, seconds=i * 2), ATTACKER, f"/hidden{i}", 404, "Nikto/2.5") for i in range(n)]

# ---------- the test scenarios: (name, ssh lines, web lines, what SHOULD fire) ----------
def scenarios():
    ns, nw = normal_traffic()
    BF, COMP, SQL, SCAN, MULTI = ("SSH Brute Force", "Brute Force Followed By Successful Login",
                                  "SQL Injection Attempt", "Web Directory Scanning", "Multi-Stage Attack")
    return [
        ("Normal traffic only", ns, nw, {}),
        ("User mistypes password twice", ns + [ssh_fail(BASE + timedelta(minutes=20, seconds=s), "10.0.0.8", "bob") for s in (0, 10)], nw, {}),
        ("Visitor hits 3 broken links", ns, nw + [web(BASE + timedelta(minutes=50, seconds=s), "198.51.100.20", f"/old{s}", 404) for s in (0, 20, 40)], {}),
        ("Brute force, no break-in", ns + brute(), nw, {BF: "HIGH"}),
        ("Brute force then break-in", ns + brute() + [ssh_ok(BASE + timedelta(minutes=62), ATTACKER)], nw, {BF: "HIGH", COMP: "CRITICAL"}),
        ("SQL injection only", ns, nw + sqli(), {SQL: "HIGH"}),
        ("Web scanning only", ns, nw + scan(), {SCAN: "HIGH"}),
        ("Full multi-stage attack", ns + brute() + [ssh_ok(BASE + timedelta(minutes=62), ATTACKER)], nw + scan() + sqli(),
         {BF: "HIGH", COMP: "CRITICAL", SQL: "HIGH", SCAN: "HIGH", MULTI: "CRITICAL"}),
        ("Admin mistypes 6 times from office", ns + [ssh_fail(BASE + timedelta(minutes=15, seconds=s * 8), "10.0.0.8", "admin") for s in range(6)], nw, {}),
        ("Slow brute force (1 try per minute)", ns + [ssh_fail(BASE + timedelta(minutes=60 + i), ATTACKER, "root") for i in range(30)], nw, {BF: "HIGH"}),
        ("Office PC guesses many accounts", ns + [ssh_fail(BASE + timedelta(minutes=40, seconds=i * 3), "10.0.0.50", ["root", "admin", "test", "oracle", "deploy"][i % 5]) for i in range(25)], nw, {BF: "MEDIUM"}),
        ("Forgetful user, 6 tries over an hour", ns + [ssh_fail(BASE + timedelta(minutes=10 * i), "10.0.0.8", "bob") for i in range(6)], nw, {}),
    ]

REQUIRED_ACTIONS = {
    "SSH Brute Force": {"block_ip", "create_ticket"},
    "SQL Injection Attempt": {"block_ip", "create_ticket"},
    "Web Directory Scanning": {"block_ip", "create_ticket"},
    "Brute Force Followed By Successful Login": {"block_ip", "disable_user", "force_password_reset", "create_ticket"},
    "Multi-Stage Attack": {"block_ip", "disable_user", "force_password_reset", "create_ticket"},
}

def run_pipeline(ssh_lines, web_lines):
    ssh_events = [auth_parser.parse_line(l) for l in ssh_lines]
    web_events = [nginx_parser.parse_line(l) for l in web_lines]
    assert None not in ssh_events + web_events, "a test log line could not be parsed"
    db.init_db()
    db.insert_events(ssh_events + web_events)
    ssh_alerts = brute_force.detect(db.fetch_events("ssh_login_failed"))
    web_alerts = web_attacks.detect(db.fetch_events("web_request"))
    alerts = ssh_alerts + web_alerts
    alerts += compromise.detect(ssh_alerts, db.fetch_events("ssh_login_success"))
    alerts += multistage.detect(web_alerts, ssh_alerts)
    for a in alerts:
        a["history"] = {"count": 0, "recent": []}      # evaluation must not use or change real memory
        score_alert(a)
    return alerts

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--llm", action="store_true", help="also test the AI model on its own (slow)")
    args = p.parse_args()

    db.DB_PATH = "eval.db"          # never touch the real soc.db
    tp = fp = fn = 0
    passed = sev_ok = sev_total = act_ok = act_total = 0
    rows, findings = [], []
    llm_hits = llm_total = 0

    for name, ssh_lines, web_lines, expected in scenarios():
        alerts = run_pipeline(ssh_lines, web_lines)
        got = {a["rule_name"]: a for a in alerts}
        s_tp = set(expected) & set(got)
        s_fp, s_fn = set(got) - set(expected), set(expected) - set(got)
        tp, fp, fn = tp + len(s_tp), fp + len(s_fp), fn + len(s_fn)
        ok = not s_fp and not s_fn
        passed += ok
        rows.append((name, sorted(expected) or ["(nothing)"], sorted(got) or ["(nothing)"], ok))
        for r in s_fp:
            findings.append(f"FALSE ALARM in '{name}': '{r}' fired but nothing malicious happened.")
        for r in s_fn:
            findings.append(f"MISSED ATTACK in '{name}': '{r}' should have fired but did not.")

        for rule in s_tp:                       # severity check
            sev_total += 1
            sev_ok += LEVEL[got[rule]["severity"]] >= LEVEL[expected[rule]]
            if LEVEL[got[rule]["severity"]] < LEVEL[expected[rule]]:
                findings.append(f"SEVERITY TOO LOW in '{name}': '{rule}' was {got[rule]['severity']}, expected {expected[rule]}.")

        for rule in s_tp:                       # agent check: does the response contain the needed actions?
            a = got[rule]
            tools = {x["tool"] for x in agent.analyze(a, use_llm=False)["actions"]}
            act_total += 1
            act_ok += REQUIRED_ACTIONS[rule] <= tools
            if args.llm and name == "Full multi-stage attack":    # does the AI do it alone, without the playbook?
                ctx = agent.gather_context(a)
                pb = PLAYBOOKS.get(a["mitre_id"], PLAYBOOKS["T1110"])
                raw = llm.ask_json(agent.build_prompt(a, ctx, pb, rag.search(agent.knowledge_query(a, ctx), 3)))
                raw_tools = {x.get("tool") for x in raw.get("actions", []) if isinstance(x, dict)} if isinstance(raw, dict) else set()
                llm_total += 1
                llm_hits += REQUIRED_ACTIONS[rule] <= raw_tools

    try:                                  # Windows can keep the file locked for a moment; that is harmless
        gc.collect()
        os.remove("eval.db")
    except OSError:
        pass

    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    lines = ["EVALUATION RESULTS", "=" * 70, "", "1) DETECTION: did the right alerts fire?", ""]
    for i, (name, exp, got, ok) in enumerate(rows, 1):
        lines.append(f"{i:>2}. {'PASS' if ok else 'FAIL'}  {name}")
        lines.append(f"       should fire: {', '.join(exp)}")
        lines.append(f"       did fire   : {', '.join(got)}")
    lines += ["", f"Scenarios passed : {passed}/{len(rows)}",
              f"Correct alerts   : {tp}   False alarms: {fp}   Missed attacks: {fn}",
              f"Precision {precision:.2f}   (of the alerts raised, how many were real)",
              f"Recall    {recall:.2f}   (of the real attacks, how many were caught)",
              f"F1 score  {f1:.2f}", "",
              "2) SEVERITY: were dangerous attacks rated high enough?",
              f"   {sev_ok}/{sev_total} correct", "",
              "3) AGENT RESPONSE: did the plan include every action it needed?",
              f"   {act_ok}/{act_total} alerts had a complete response plan (playbook mode)"]
    if args.llm:
        lines.append(f"   AI model ALONE (no playbook safety net): {llm_hits}/{llm_total} complete")
        lines.append("   The difference is exactly what the playbook guardrail protects against.")
    lines += ["", "FINDINGS (things to improve)", "-" * 70] + (findings or ["none"])
    report = "\n".join(lines)
    print(report)

    os.makedirs("docs", exist_ok=True)
    with open("docs/EVALUATION.md", "w", encoding="utf-8") as f:
        f.write("# Evaluation\n\n```\n" + report + "\n```\n")
    print("\nSaved docs/EVALUATION.md")

if __name__ == "__main__":
    main()
