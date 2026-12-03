# T1190 Exploit Public-Facing Application (SQL injection)
mitre: T1190

## What it is
Attackers exploit weaknesses in internet-facing applications. SQL injection is a common example. The attacker places database commands inside a web request, such as UNION SELECT, OR 1=1, a comment marker or DROP TABLE, so that the application runs them against its database. This can leak usernames and passwords, change data or destroy tables.

## How it appears in logs
Web requests where the URL contains SQL keywords such as union select, or 1=1, sleep(, information_schema or drop table, often URL-encoded. Server error status codes such as 500 after these requests. Automated tools identify themselves in the user agent, for example sqlmap.

## Recommended response
Block the attacking IP at the firewall or web application firewall. Ask developers to check the affected page and fix it with parameterised queries and input validation. Review database and application logs for signs that data was read or changed. Rotate database credentials if there is any sign of success. Open a ticket for the development team.

## False positives
Security scanners run by your own team can look the same, so check whether the source IP is an approved scanner. A blog post or search query that happens to contain the word select is usually harmless, which is why the rule needs several matching requests.
