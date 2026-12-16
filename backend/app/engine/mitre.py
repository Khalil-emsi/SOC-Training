"""Names of the MITRE ATT&CK techniques that scenarios refer to.

Only for display: a scenario may use a technique that isn't listed, and then shows its ID.
"""

from __future__ import annotations

from pydantic import BaseModel

NAMES = {
    "T1003": "OS Credential Dumping",
    "T1021.001": "Remote Services: Remote Desktop Protocol",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1021.004": "Remote Services: SSH",
    "T1041": "Exfiltration Over C2 Channel",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1052.001": "Exfiltration over USB",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1078": "Valid Accounts",
    "T1078.004": "Valid Accounts: Cloud Accounts",
    "T1098.004": "Account Manipulation: SSH Authorized Keys",
    "T1110": "Brute Force",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1114.003": "Email Collection: Email Forwarding Rule",
    "T1190": "Exploit Public-Facing Application",
    "T1486": "Data Encrypted for Impact",
    "T1490": "Inhibit System Recovery",
    "T1496": "Resource Hijacking",
    "T1498": "Network Denial of Service",
    "T1505.003": "Server Software Component: Web Shell",
    "T1528": "Steal Application Access Token",
    "T1534": "Internal Spearphishing",
    "T1564.008": "Hide Artifacts: Email Hiding Rules",
    "T1566": "Phishing",
    "T1566.002": "Phishing: Spearphishing Link",
    "T1567.002": "Exfiltration to Cloud Storage",
    "T1657": "Financial Theft",
    "T1595.002": "Active Scanning: Vulnerability Scanning",
}


class Technique(BaseModel):
    id: str
    name: str | None
    url: str


def technique(mitre_id: str) -> Technique:
    return Technique(
        id=mitre_id,
        name=NAMES.get(mitre_id),
        url=f"https://attack.mitre.org/techniques/{mitre_id.replace('.', '/')}/",
    )
