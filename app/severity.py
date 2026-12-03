"""Works out how dangerous an alert is, using simple points."""

# How important each server is (1 = low, 3 = very important)
ASSET_VALUE = {"web-server-01": 3}

BASE_POINTS = {
    "SSH Brute Force": 30,
    "Brute Force Followed By Successful Login": 60,
    "SQL Injection Attempt": 50,
    "Web Directory Scanning": 30,
    "Multi-Stage Attack": 70,
}

def is_internal(ip):
    return ip.startswith(("10.", "192.168.", "172.16."))

def score_alert(alert, prior=0):
    """prior = how many earlier incidents (from case memory) came from the same IP."""
    points = BASE_POINTS.get(alert["rule_name"], 20)
    reasons = [f"base points for '{alert['rule_name']}': {points}"]

    if alert["event_count"] >= 20:
        points += 15
        reasons.append("many attempts (20 or more): +15")

    if not is_internal(alert["src_ip"]):
        points += 15
        reasons.append("attacker IP is outside the company network: +15")

    value = ASSET_VALUE.get(alert["host"], 1)
    points += value * 3
    reasons.append(f"server importance {value}/3: +{value * 3}")

    if prior >= 3:
        points += 25
        reasons.append(f"repeat offender, {prior} earlier incidents from this IP: +25")
    elif prior >= 1:
        points += 10
        reasons.append(f"seen before, {prior} earlier incident(s) from this IP: +10")

    points = min(points, 100)
    if points >= 90:
        level = "CRITICAL"
    elif points >= 60:
        level = "HIGH"
    elif points >= 40:
        level = "MEDIUM"
    else:
        level = "LOW"

    alert["severity"] = level
    alert["score"] = points
    alert["reasons"] = reasons
    return alert
