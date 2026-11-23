"""A tiny offline slice of MITRE ATT&CK (Enterprise).

Only the techniques referenced by the shipped rules are listed. Keeping it
offline means the report generator never makes a network call -- a security tool
that phones home during an investigation is a tool nobody will run.
"""

from __future__ import annotations

TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1021.001": ("Remote Desktop Protocol", "Lateral Movement"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
    "T1053.005": ("Scheduled Task", "Persistence"),
    "T1059.001": ("PowerShell", "Execution"),
    "T1059.004": ("Unix Shell", "Execution"),
    "T1070.001": ("Clear Windows Event Logs", "Defense Evasion"),
    "T1078": ("Valid Accounts", "Defense Evasion"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1110.001": ("Password Guessing", "Credential Access"),
    "T1110.003": ("Password Spraying", "Credential Access"),
    "T1136.001": ("Create Account: Local Account", "Persistence"),
    "T1543.003": ("Windows Service", "Persistence"),
    "T1548.003": ("Sudo and Sudo Caching", "Privilege Escalation"),
    "T1566.001": ("Spearphishing Attachment", "Initial Access"),
}


def technique_name(technique_id: str, fallback: str = "") -> str:
    name = TECHNIQUES.get(technique_id, (fallback, ""))[0]
    return name or fallback


def technique_tactic(technique_id: str, fallback: str = "") -> str:
    tactic = TECHNIQUES.get(technique_id, ("", fallback))[1]
    return tactic or fallback


def technique_url(technique_id: str) -> str:
    """Build the attack.mitre.org URL, handling sub-techniques (T1110.001)."""
    if not technique_id:
        return ""
    base, _, sub = technique_id.partition(".")
    if sub:
        return f"https://attack.mitre.org/techniques/{base}/{sub}/"
    return f"https://attack.mitre.org/techniques/{base}/"
