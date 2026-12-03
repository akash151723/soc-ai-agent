# Evaluation

```
EVALUATION RESULTS
======================================================================

1) DETECTION: did the right alerts fire?

 1. PASS  Normal traffic only
       should fire: (nothing)
       did fire   : (nothing)
 2. PASS  User mistypes password twice
       should fire: (nothing)
       did fire   : (nothing)
 3. PASS  Visitor hits 3 broken links
       should fire: (nothing)
       did fire   : (nothing)
 4. PASS  Brute force, no break-in
       should fire: SSH Brute Force
       did fire   : SSH Brute Force
 5. PASS  Brute force then break-in
       should fire: Brute Force Followed By Successful Login, SSH Brute Force
       did fire   : Brute Force Followed By Successful Login, SSH Brute Force
 6. PASS  SQL injection only
       should fire: SQL Injection Attempt
       did fire   : SQL Injection Attempt
 7. PASS  Web scanning only
       should fire: Web Directory Scanning
       did fire   : Web Directory Scanning
 8. PASS  Full multi-stage attack
       should fire: Brute Force Followed By Successful Login, Multi-Stage Attack, SQL Injection Attempt, SSH Brute Force, Web Directory Scanning
       did fire   : Brute Force Followed By Successful Login, Multi-Stage Attack, SQL Injection Attempt, SSH Brute Force, Web Directory Scanning
 9. PASS  Admin mistypes 6 times from office
       should fire: (nothing)
       did fire   : (nothing)
10. PASS  Slow brute force (1 try per minute)
       should fire: SSH Brute Force
       did fire   : SSH Brute Force
11. PASS  Office PC guesses many accounts
       should fire: SSH Brute Force
       did fire   : SSH Brute Force
12. PASS  Forgetful user, 6 tries over an hour
       should fire: (nothing)
       did fire   : (nothing)

Scenarios passed : 12/12
Correct alerts   : 12   False alarms: 0   Missed attacks: 0
Precision 1.00   (of the alerts raised, how many were real)
Recall    1.00   (of the real attacks, how many were caught)
F1 score  1.00

2) SEVERITY: were dangerous attacks rated high enough?
   12/12 correct

3) AGENT RESPONSE: did the plan include every action it needed?
   12/12 alerts had a complete response plan (playbook mode)

FINDINGS (things to improve)
----------------------------------------------------------------------
none
```
