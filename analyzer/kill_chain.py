"""
Kill Chain Mapping Engine
Maps email investigation findings to Lockheed Martin Cyber Kill Chain stages.
"""


def map_to_kill_chain(parsed_email: dict, threat_intel: dict) -> list:
    """Map findings to kill chain stages with evidence and confidence."""
    stages = []

    # Stage 1: Reconnaissance
    recon_evidence = []
    meta = parsed_email.get("metadata", {})
    if meta.get("to"):
        recon_evidence.append(f"Targeted recipient: {meta['to']}")
    if any(kw in meta.get("subject", "").lower() for kw in ["account", "password", "verify", "security"]):
        recon_evidence.append("Subject uses targeted social engineering language")
    stages.append({
        "stage": "Reconnaissance",
        "number": 1,
        "icon": "🔍",
        "reached": len(recon_evidence) > 0,
        "confidence": min(len(recon_evidence) * 40, 80),
        "evidence": recon_evidence,
        "description": "Attacker gathered information about the target to craft a convincing email."
    })

    # Stage 2: Weaponization
    weapon_evidence = []
    urls = parsed_email.get("urls", [])
    atts = parsed_email.get("attachments", [])
    if urls:
        weapon_evidence.append(f"Email contains {len(urls)} embedded URL(s)")
    if atts:
        weapon_evidence.append(f"Email contains {len(atts)} attachment(s)")
    for a in atts:
        if a.get("is_dangerous_type"):
            weapon_evidence.append(f"Dangerous file type: {a['filename']}")
    # Check VT results for malicious content
    for d in threat_intel.get("domains", []):
        if d.get("malicious", 0) > 0:
            weapon_evidence.append(f"Domain {d.get('domain','')} flagged by {d['malicious']} engines")
    for h in threat_intel.get("hashes", []):
        if h.get("malicious", 0) > 0:
            weapon_evidence.append(f"Attachment hash flagged by {h['malicious']} engines")
    stages.append({
        "stage": "Weaponization",
        "number": 2,
        "icon": "⚔️",
        "reached": len(weapon_evidence) > 0,
        "confidence": min(len(weapon_evidence) * 30, 95),
        "evidence": weapon_evidence,
        "description": "Attacker crafted malicious payload (links, attachments, or credential forms)."
    })

    # Stage 3: Delivery
    delivery_evidence = []
    delivery_evidence.append("Email was delivered to recipient's inbox")
    auth = parsed_email.get("authentication", {})
    for proto in ["spf", "dkim", "dmarc"]:
        r = auth.get(proto, {})
        if r.get("is_fail"):
            delivery_evidence.append(f"{proto.upper()} failed — email may be spoofed")
        elif r.get("is_pass"):
            delivery_evidence.append(f"{proto.upper()} passed — sender authenticated")
        else:
            delivery_evidence.append(f"{proto.upper()} not configured")
    # Check sending IP reputation
    for ip_result in threat_intel.get("ips", []):
        score = ip_result.get("abuse_score", 0)
        if score > 50:
            delivery_evidence.append(f"Sending IP {ip_result.get('ip','')} has abuse score {score}%")
    stages.append({
        "stage": "Delivery",
        "number": 3,
        "icon": "📧",
        "reached": True,
        "confidence": 100,
        "evidence": delivery_evidence,
        "description": "The phishing email was transmitted to the target's mailbox."
    })

    # Stage 4: Exploitation
    exploit_evidence = []
    indicators = parsed_email.get("suspicious_indicators", [])
    for ind in indicators:
        if ind.get("severity") in ("critical", "high"):
            exploit_evidence.append(f"[{ind['severity'].upper()}] {ind['title']}")
    for u in threat_intel.get("urls", []):
        if u.get("malicious", 0) > 0:
            exploit_evidence.append(f"Malicious URL detected: {u.get('url','')[:60]}")
    body = parsed_email.get("body_text", "").lower()
    if any(kw in body for kw in ["click here", "login", "sign in", "verify", "confirm"]):
        exploit_evidence.append("Body contains credential harvesting language")
    stages.append({
        "stage": "Exploitation",
        "number": 4,
        "icon": "💥",
        "reached": len(exploit_evidence) > 0,
        "confidence": min(len(exploit_evidence) * 25, 90),
        "evidence": exploit_evidence,
        "description": "Victim interaction would trigger credential theft, malware download, or code execution."
    })

    # Stage 5: Installation
    install_evidence = []
    for a in atts:
        if a.get("is_dangerous_type"):
            install_evidence.append(f"Executable/macro-enabled attachment: {a['filename']}")
    for h in threat_intel.get("hashes", []):
        if h.get("malicious", 0) > 0:
            install_evidence.append(f"Known malware (VT: {h['malicious']} detections)")
    stages.append({
        "stage": "Installation",
        "number": 5,
        "icon": "📦",
        "reached": len(install_evidence) > 0,
        "confidence": min(len(install_evidence) * 40, 95),
        "evidence": install_evidence if install_evidence else ["No installation payload detected"],
        "description": "Malware would be installed on the victim's system via attachment execution."
    })

    # Stage 6: Command & Control
    c2_evidence = []
    for u in threat_intel.get("urls", []):
        if u.get("malicious", 0) > 0:
            c2_evidence.append(f"Potential C2 callback URL: {u.get('url','')[:60]}")
    for d in threat_intel.get("domains", []):
        if d.get("malicious", 0) > 0:
            c2_evidence.append(f"Malicious domain could serve as C2: {d.get('domain','')}")
    stages.append({
        "stage": "Command & Control",
        "number": 6,
        "icon": "📡",
        "reached": len(c2_evidence) > 0,
        "confidence": min(len(c2_evidence) * 35, 85),
        "evidence": c2_evidence if c2_evidence else ["No C2 infrastructure identified"],
        "description": "Attacker would establish persistent remote access to the compromised system."
    })

    # Stage 7: Actions on Objectives
    action_evidence = []
    if any("credential" in e.lower() or "login" in e.lower() or "password" in e.lower() for e in exploit_evidence):
        action_evidence.append("Goal: Credential harvesting / account takeover")
    if install_evidence:
        action_evidence.append("Goal: Malware deployment / system compromise")
    if any("financial" in body or "payment" in body or "invoice" in body or "wire" in body for _ in [1]):
        action_evidence.append("Goal: Financial fraud / BEC")
    if not action_evidence and exploit_evidence:
        action_evidence.append("Goal: Data theft or unauthorized access (inferred)")
    stages.append({
        "stage": "Actions on Objectives",
        "number": 7,
        "icon": "🎯",
        "reached": len(action_evidence) > 0,
        "confidence": min(len(action_evidence) * 30, 80),
        "evidence": action_evidence if action_evidence else ["Objective not clearly determined"],
        "description": "The attacker's ultimate goal — data theft, financial fraud, or persistent access."
    })

    return stages
