"""The AI agent: investigates an alert, decides what to do, and (with approval) acts."""
from app import db
from agent import llm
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

def build_prompt(alert, ctx, playbook):
    allowed = ", ".join(TOOLS)
    return f"""You are a SOC analyst assistant. Analyse this security alert.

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
    result = llm.ask_json(build_prompt(alert, ctx, playbook)) if use_llm else None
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
