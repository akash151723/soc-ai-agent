# T1595 Active Scanning
mitre: T1595

## What it is
Before attacking, adversaries probe a target to learn what is exposed. Web scanning tools request many guessed paths such as admin, wp-login.php, .env, backup.zip and .git/config to find hidden pages, backups and vulnerable software. This is reconnaissance, the first step of many attacks.

## How it appears in logs
A large number of requests from one IP in a short time, most returning 404 not found. Paths that normal visitors never request. User agents of scanning tools such as Nikto, gobuster or dirbuster.

## Recommended response
Block or rate limit the scanning IP. Check that none of the guessed paths exist and are exposed, especially configuration files, backups and admin panels. Remove or protect anything the scanner could have found. Watch for follow-up attacks from the same IP, because scanning often comes before exploitation. Record the activity in a ticket.

## False positives
Search engine crawlers and uptime monitors can generate many 404 responses. A normal visitor following two broken links is not scanning. Look at the rate and at how unusual the requested paths are.
