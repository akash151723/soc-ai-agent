"""Full pipeline: logs -> parse -> store -> detect -> correlate -> memory -> score -> AI agent -> response -> memory.

Run:
    python main.py                  (asks you to approve dangerous actions)
    python main.py --yes            (approves automatically, for demos)
    python main.py --no-llm         (skip the AI model, use backup playbook logic)
    python main.py --reset-memory   (forget all past incidents, then run)
"""
import argparse
from parsers import auth_parser, nginx_parser
from app import db
from app.severity import score_alert
from rules import brute_force, compromise, web_attacks, multistage
from agent import agent, memory

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--yes", action="store_true", help="auto-approve actions")
    p.add_argument("--no-llm", action="store_true", help="do not call the AI model")
    p.add_argument("--reset-memory", action="store_true", help="forget all past incidents first")
    args = p.parse_args()

    if args.reset_memory:
        memory.reset()
        print("[memory] cleared all past incidents")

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

    # Look in memory BEFORE scoring, so repeat attackers get a higher score
    for a in alerts:
        a["history"] = memory.recall(a)
        score_alert(a, prior=a["history"]["count"])
        db.insert_alert(a)
    print(f"[2] {len(alerts)} alert(s) raised and scored\n")

    for a in alerts:
        print("=" * 70)
        print(f"[{a['severity']}] score {a['score']}/100 - {a['rule_name']} ({a['mitre_id']})")
        print(f"    {a['description']}")
        print(f"    MEMORY: {memory.describe(a['history'])}")
        analysis = agent.analyze(a, use_llm=not args.no_llm)
        print(f"\n  AGENT ANALYSIS (by {analysis['source']}):")
        print(f"    Attack : {analysis['attack_type']}  (confidence: {analysis['confidence']})")
        print(f"    Summary: {analysis['summary']}")
        print("\n  KNOWLEDGE USED (RAG):")
        for d in analysis["sources"]:
            print(f"    - {d['source']} / {d['section']}  (relevance {d['score']})")
        print("\n  AGENT RESPONSE:")
        done = agent.respond(a, analysis, auto_approve=args.yes)
        memory.store(a, analysis, done)
        print()

if __name__ == "__main__":
    main()
