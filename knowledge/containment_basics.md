# Incident containment basics
mitre: general

## Order of response
First contain, then investigate, then recover. Stop the attacker from reaching your systems by blocking the source IP. Protect accounts by disabling compromised ones and resetting credentials. Preserve evidence by keeping the logs. Record every action taken and who approved it.

## Human approval
Actions that block traffic, disable accounts or reset passwords can disrupt real users, so a person should approve them. Blocking the wrong IP or locking the wrong account can cause an outage. Lookups and ticket creation are safe to automate.

## Severity guidance
Critical means an attacker has likely gained access and needs immediate action. High means an active attack is under way but access is not confirmed. Medium and low are suspicious activity to watch and tune.
