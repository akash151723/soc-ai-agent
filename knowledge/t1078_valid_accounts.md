# T1078 Valid Accounts
mitre: T1078

## What it is
Attackers who obtain real credentials, for example by brute force, phishing or buying leaked passwords, log in as a normal user. This lets them blend in with legitimate activity and keep access for a long time. Privileged accounts such as root or administrator are especially valuable.

## How it appears in logs
A successful login from an unfamiliar external IP, especially right after many failed logins from the same IP. A login to a privileged account such as root from the internet. Logins at unusual hours or from unusual countries.

## Recommended response
Treat the account as compromised. Disable or lock the account at once. Force a password reset and revoke active sessions and keys. Block the source IP. Review what the account did after the login, such as new users, new keys, changed files and outgoing connections. Open a critical incident.

## False positives
A legitimate user travelling or using a new VPN can log in from a new IP. Confirm with the account owner before closing the incident, but disable first if the login followed a brute force burst.
