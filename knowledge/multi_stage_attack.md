# Multi-stage attack (kill chain correlation)
mitre: T1595 T1190 T1110

## What it is
A planned attack moves through stages: reconnaissance, exploitation, then gaining access. When one source IP scans a website, attempts SQL injection, and then brute forces SSH, the separate alerts are connected steps of the same intrusion. Correlating them shows intent and makes the incident far more serious than any single alert.

## How it appears in logs
The same source IP appears in web scanning alerts, SQL injection alerts and SSH brute force alerts, in time order. The attacker may succeed on one path after failing on another.

## Recommended response
Treat as a critical incident. Block the attacker IP on every service immediately. Check every system the IP touched for successful access. Lock any account the attacker logged in to and force password resets. Preserve logs as evidence. Notify the incident response lead and review the whole path the attacker took.

## False positives
Very rare. An authorised penetration test follows the same pattern, so confirm whether a test is scheduled before treating it as a real attack, but contain first if there is any doubt.
