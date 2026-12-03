# SSH hardening
mitre: T1110 T1078

## Prevention
Disable password login for SSH and use key based authentication. Disable direct root login. Enforce multi-factor authentication where possible. Limit which IPs can reach SSH using a firewall or VPN. Use tools such as fail2ban to block IPs after repeated failures. Keep the SSH service updated.

## After a brute force incident
Check the authentication log for accepted logins from the attacking IP. Review authorised keys for unknown entries. Check for new users and scheduled tasks added by the attacker.
