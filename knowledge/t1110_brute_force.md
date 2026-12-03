# T1110 Brute Force
mitre: T1110

## What it is
Brute force is when an attacker guesses passwords again and again until one works. Automated tools try thousands of username and password pairs against services such as SSH, RDP and web logins. Password spraying is a variant that tries one common password across many accounts to avoid lockouts.

## How it appears in logs
Many "Failed password" lines for SSH from one source IP in a short time. Often many different usernames, including invalid users such as admin, test and oracle. A burst of failures followed by one "Accepted password" from the same IP means the guessing probably succeeded.

## Recommended response
Block the attacking IP at the firewall. Check whether any login from that IP succeeded and if so treat the account as compromised. Enforce account lockout or rate limiting. Require multi-factor authentication and disable password login for SSH in favour of keys. Open a ticket to record the incident.

## False positives
A real user who mistypes a password two or three times is not an attack. A single failure burst from an internal IP may be a misconfigured script or a forgotten password. Check the source IP and the number of different accounts tried before escalating.
