"""
MITRE ATT&CK Mapping Engine
Maps email investigation findings to MITRE ATT&CK for Enterprise techniques.
Focused on Initial Access, Execution, and Phishing sub-techniques.
"""

# Technique definitions relevant to phishing campaigns
TECHNIQUES = {
    "T1566": {
        "id": "T1566", "name": "Phishing", "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T1566/",
        "description": "Adversaries send phishing messages to gain access to victim systems."
    },
    "T1566.001": {
        "id": "T1566.001", "name": "Spearphishing Attachment", "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T1566/001/",
        "description": "Adversaries send spearphishing emails with malicious attachments."
    },
    "T1566.002": {
        "id": "T1566.002", "name": "Spearphishing Link", "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T1566/002/",
        "description": "Adversaries send spearphishing emails with a malicious link."
    },
    "T1204": {
        "id": "T1204", "name": "User Execution", "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1204/",
        "description": "Adversary relies on specific actions by a user to execute malicious code."
    },
    "T1204.001": {
        "id": "T1204.001", "name": "Malicious Link", "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1204/001/",
        "description": "User is tricked into clicking a link that leads to malicious content."
    },
    "T1204.002": {
        "id": "T1204.002", "name": "Malicious File", "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1204/002/",
        "description": "User is tricked into opening a malicious file such as a macro-enabled document."
    },
    "T1056.003": {
        "id": "T1056.003", "name": "Web Portal Capture", "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1056/003/",
        "description": "Adversary creates a fake web portal to capture credentials entered by victims."
    },
    "T1078": {
        "id": "T1078", "name": "Valid Accounts", "tactic": "Defense Evasion / Persistence",
        "url": "https://attack.mitre.org/techniques/T1078/",
        "description": "Adversary uses credentials obtained through phishing to gain access."
    },
    "T1036": {
        "id": "T1036", "name": "Masquerading", "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1036/",
        "description": "Adversary disguises identity or malicious artifacts as legitimate ones."
    },
    "T1036.005": {
        "id": "T1036.005", "name": "Match Legitimate Name or Location", "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1036/005/",
        "description": "Adversary renames or structures malware to match legitimate file/domain names."
    },
    "T1583.001": {
        "id": "T1583.001", "name": "Domains", "tactic": "Resource Development",
        "url": "https://attack.mitre.org/techniques/T1583/001/",
        "description": "Adversary registers domains for phishing infrastructure."
    },
    "T1598.003": {
        "id": "T1598.003", "name": "Spearphishing Link (Recon)", "tactic": "Reconnaissance",
        "url": "https://attack.mitre.org/techniques/T1598/003/",
        "description": "Adversary sends phishing links to gather information before an attack."
    },
    "T1071.003": {
        "id": "T1071.003", "name": "Mail Protocols", "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1071/003/",
        "description": "Adversary uses email protocols for C2 communication."
    },
}


def map_to_mitre(parsed_email: dict, threat_intel: dict, kill_chain: list) -> list:
    """Return a list of relevant MITRE ATT&CK technique matches with evidence."""
    matched = []
    seen = set()

    meta = parsed_email.get("metadata", {})
    indicators = parsed_email.get("suspicious_indicators", [])
    urls = parsed_email.get("urls", [])
    attachments = parsed_email.get("attachments", [])
    auth = parsed_email.get("authentication", {})
    body = parsed_email.get("body_text", "").lower()

    def add(tid, evidence_list):
        if tid not in seen:
            seen.add(tid)
            t = dict(TECHNIQUES[tid])
            t["evidence"] = evidence_list
            matched.append(t)

    # T1566 — General phishing (always applies if we're investigating a suspicious email)
    add("T1566", ["Email submitted for phishing investigation"])

    # T1566.001 — Spearphishing Attachment
    if attachments:
        add("T1566.001", [f"Attachment found: {a['filename']}" for a in attachments])

    # T1566.002 — Spearphishing Link
    if urls:
        add("T1566.002", [f"Embedded URL: {u['url'][:80]}" for u in urls[:3]])

    # T1204.001 — User clicks malicious link
    if urls:
        add("T1204.001", ["Email contains clickable URLs designed to harvest credentials"])

    # T1204.002 — User opens malicious file
    for a in attachments:
        if a.get("is_dangerous_type"):
            add("T1204.002", [f"Dangerous attachment type: {a['filename']}"])
            break

    # T1056.003 — Web portal capture (credential harvesting)
    cred_keywords = ["login", "verify", "sign in", "confirm", "password", "credentials"]
    cred_hits = [kw for kw in cred_keywords if kw in body]
    if cred_hits or any(kw in meta.get("subject", "").lower() for kw in cred_keywords):
        add("T1056.003", [f"Credential harvesting language detected: {', '.join(cred_hits) or 'subject line keywords'}"])

    # T1036 / T1036.005 — Masquerading / lookalike domain
    lookalike = [i for i in indicators if i.get("type") == "lookalike_domain"]
    if lookalike:
        add("T1036", [i["description"] for i in lookalike])
        add("T1036.005", [f"Domain '{meta.get('from_domain','')}' mimics a trusted brand"])

    # T1583.001 — Domain registered for phishing
    for d in threat_intel.get("domains", []):
        if d.get("malicious", 0) > 0:
            add("T1583.001", [f"Domain {d.get('domain','')} flagged by {d['malicious']} VT engines"])
            break

    # T1078 — Valid accounts (objective)
    if any("account" in s["stage"].lower() or "credential" in " ".join(s.get("evidence", [])).lower()
           for s in kill_chain if s.get("reached")):
        add("T1078", ["Phishing attempt aimed at capturing valid account credentials"])

    # T1071.003 — Mail protocols for C2
    for u in threat_intel.get("urls", []):
        if u.get("malicious", 0) > 0:
            add("T1071.003", [f"Malicious URL may serve as C2 channel: {u.get('url','')[:60]}"])
            break

    # T1598.003 — Recon via phishing link
    if meta.get("to") and urls:
        add("T1598.003", [f"Targeted recipient '{meta['to']}' received reconnaissance-style phishing link"])

    # Sort: Resource Development → Recon → Initial Access → Execution → Credential Access → Defense Evasion → C2
    tactic_order = {
        "Resource Development": 0,
        "Reconnaissance": 1,
        "Initial Access": 2,
        "Execution": 3,
        "Credential Access": 4,
        "Defense Evasion / Persistence": 5,
        "Defense Evasion": 6,
        "Command and Control": 7,
    }
    matched.sort(key=lambda x: tactic_order.get(x["tactic"], 99))
    return matched
