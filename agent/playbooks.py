"""Knowledge base: what each attack is and what to do about it.
(Later we move this into a vector database for RAG. For now it is a simple lookup.)"""

PLAYBOOKS = {
    "T1110": {
        "name": "Brute Force (password guessing)",
        "explain": "An attacker is trying many passwords to break into an account.",
        "actions": [
            ("lookup_ip_reputation", "Check if the attacker IP is already known as malicious"),
            ("block_ip", "Stop the attacker from reaching the server"),
            ("create_ticket", "Record the incident for the security team"),
        ],
    },
    "T1110 + T1078": {
        "name": "Brute Force followed by successful login (account compromise)",
        "explain": "The attacker guessed a password and logged in. The account is now in attacker hands.",
        "actions": [
            ("lookup_ip_reputation", "Check if the attacker IP is already known as malicious"),
            ("block_ip", "Cut off the attacker's access immediately"),
            ("disable_user", "Lock the compromised account so the attacker cannot keep using it"),
            ("force_password_reset", "Make the real owner choose a new password"),
            ("create_ticket", "Open a critical incident for investigation"),
        ],
    },
    "T1190": {
        "name": "SQL Injection (attack on the website's database)",
        "explain": "An attacker is sending database commands through the website to steal or change data.",
        "actions": [
            ("lookup_ip_reputation", "Check if the attacker IP is already known as malicious"),
            ("block_ip", "Stop the attacker from reaching the website"),
            ("create_ticket", "Ask developers to check the website for SQL injection weaknesses"),
        ],
    },
    "T1595": {
        "name": "Web scanning (hunting for hidden pages)",
        "explain": "An automated tool is probing the website for hidden or vulnerable pages.",
        "actions": [
            ("lookup_ip_reputation", "Check if the scanner IP is already known as malicious"),
            ("block_ip", "Block the scanner before it finds a weakness"),
            ("create_ticket", "Record the scanning activity"),
        ],
    },
    "T1595 + T1190 + T1110": {
        "name": "Multi-stage attack (website recon, SQL injection, then SSH break-in attempt)",
        "explain": "One attacker is working step by step: scanning the website, attacking its database, then trying to log in to the server.",
        "actions": [
            ("lookup_ip_reputation", "Check if the attacker IP is already known as malicious"),
            ("block_ip", "Cut off the attacker on every service"),
            ("disable_user", "Lock any account the attacker logged in to"),
            ("force_password_reset", "Reset passwords for accounts the attacker touched"),
            ("create_ticket", "Open a critical incident: the attacker is actively working through our systems"),
        ],
    },
}
