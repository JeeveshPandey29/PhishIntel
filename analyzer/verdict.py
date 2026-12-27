"""
Verdict Engine
Aggregates all findings into a risk score and determines TP/FP with recommended actions.
"""


def generate_verdict(parsed_email: dict, threat_intel: dict, kill_chain: list) -> dict:
    """Generate final investigation verdict."""
    score = 0
    factors = []
    
    # === Authentication scoring ===
    auth = parsed_email.get("authentication", {})
    for proto in ["spf", "dkim", "dmarc"]:
        r = auth.get(proto, {})
        if r.get("is_fail"):
            pts = 20 if proto == "dmarc" else 15
            score += pts
            factors.append({"factor": f"{proto.upper()} failed", "points": pts, "category": "authentication"})
        elif r.get("status") == "not_found":
            score += 5
            factors.append({"factor": f"{proto.upper()} missing", "points": 5, "category": "authentication"})

    # === Suspicious indicators scoring ===
    severity_scores = {"critical": 20, "high": 15, "medium": 8, "low": 3}
    for ind in parsed_email.get("suspicious_indicators", []):
        pts = severity_scores.get(ind.get("severity", "low"), 3)
        score += pts
        factors.append({"factor": ind["title"], "points": pts, "category": "indicator"})

    # === Threat intel scoring ===
    for d in threat_intel.get("domains", []):
        mal = d.get("malicious", 0)
        if mal > 0:
            pts = min(mal * 3, 25)
            score += pts
            factors.append({"factor": f"Domain {d.get('domain','')} flagged by {mal} engines", "points": pts, "category": "threat_intel"})

    for u in threat_intel.get("urls", []):
        mal = u.get("malicious", 0)
        if mal > 0:
            pts = min(mal * 3, 25)
            score += pts
            factors.append({"factor": f"URL flagged by {mal} engines", "points": pts, "category": "threat_intel"})

    for ip_r in threat_intel.get("ips", []):
        abuse = ip_r.get("abuse_score", 0)
        if abuse > 50:
            pts = min(abuse // 4, 20)
            score += pts
            factors.append({"factor": f"IP {ip_r.get('ip','')} abuse score {abuse}%", "points": pts, "category": "threat_intel"})

    for h in threat_intel.get("hashes", []):
        mal = h.get("malicious", 0)
        if mal > 0:
            pts = min(mal * 2, 30)
            score += pts
            factors.append({"factor": f"Attachment hash flagged by {mal} engines", "points": pts, "category": "threat_intel"})

    # === Kill chain depth scoring ===
    reached_stages = sum(1 for s in kill_chain if s.get("reached"))
    if reached_stages >= 5:
        score += 15
        factors.append({"factor": f"{reached_stages}/7 kill chain stages reached", "points": 15, "category": "kill_chain"})
    elif reached_stages >= 3:
        score += 8
        factors.append({"factor": f"{reached_stages}/7 kill chain stages reached", "points": 8, "category": "kill_chain"})

    # Cap score at 100
    score = min(score, 100)

    # === Determine verdict ===
    if score >= 70:
        verdict = "TRUE_POSITIVE"
        verdict_label = "True Positive — Confirmed Phishing"
        severity = "critical"
    elif score >= 45:
        verdict = "TRUE_POSITIVE"
        verdict_label = "True Positive — Likely Phishing"
        severity = "high"
    elif score >= 25:
        verdict = "SUSPICIOUS"
        verdict_label = "Suspicious — Requires Further Analysis"
        severity = "medium"
    else:
        verdict = "FALSE_POSITIVE"
        verdict_label = "False Positive — Likely Legitimate"
        severity = "low"

    # === Recommended actions ===
    actions = _get_actions(verdict, score, parsed_email, threat_intel)

    return {
        "risk_score": score,
        "verdict": verdict,
        "verdict_label": verdict_label,
        "severity": severity,
        "scoring_factors": sorted(factors, key=lambda x: x["points"], reverse=True),
        "recommended_actions": actions,
        "kill_chain_depth": reached_stages,
        "summary": _build_summary(verdict, score, parsed_email, reached_stages)
    }


def _get_actions(verdict, score, parsed_email, threat_intel):
    actions = []
    meta = parsed_email.get("metadata", {})
    if verdict == "TRUE_POSITIVE":
        actions.append({"action": "Quarantine/Delete Email", "priority": "immediate", "icon": "🗑️",
            "detail": "Remove the email from the recipient's mailbox immediately."})
        actions.append({"action": "Block Sender Domain", "priority": "immediate", "icon": "🚫",
            "detail": f"Add '{meta.get('from_domain','')}' to the email gateway blocklist."})
        actions.append({"action": "Report to Abuse Contact", "priority": "high", "icon": "📢",
            "detail": "Submit abuse reports to the hosting provider and registrar."})
        if parsed_email.get("urls"):
            actions.append({"action": "Block Malicious URLs", "priority": "immediate", "icon": "🔗",
                "detail": "Add extracted URLs to web proxy/firewall blocklist."})
        if parsed_email.get("attachments"):
            actions.append({"action": "Block Attachment Hashes", "priority": "high", "icon": "📎",
                "detail": "Add file hashes to endpoint protection blocklist."})
        actions.append({"action": "User Awareness Alert", "priority": "medium", "icon": "📋",
            "detail": "Notify the recipient and team about this phishing attempt."})
        actions.append({"action": "Check for Clicks/Downloads", "priority": "high", "icon": "🔎",
            "detail": "Review proxy/EDR logs to see if the user interacted with the email."})
    elif verdict == "SUSPICIOUS":
        actions.append({"action": "Escalate for Review", "priority": "high", "icon": "⬆️",
            "detail": "Forward to senior analyst or threat intel team for deeper analysis."})
        actions.append({"action": "Hold Email in Quarantine", "priority": "medium", "icon": "⏸️",
            "detail": "Keep the email quarantined pending investigation completion."})
        actions.append({"action": "Request Sender Verification", "priority": "medium", "icon": "✉️",
            "detail": "Contact the supposed sender through a known-good channel to verify."})
    else:
        actions.append({"action": "Release Email", "priority": "low", "icon": "✅",
            "detail": "Allow the email to be delivered to the recipient."})
        actions.append({"action": "Document Finding", "priority": "low", "icon": "📝",
            "detail": "Log as false positive for tuning detection rules."})
    return actions


def _build_summary(verdict, score, parsed_email, depth):
    meta = parsed_email.get("metadata", {})
    if verdict == "TRUE_POSITIVE":
        return (f"This email from '{meta.get('from','')}' with subject "
                f"'{meta.get('subject','')}' is a CONFIRMED PHISHING attempt. "
                f"Risk score: {score}/100. {depth}/7 kill chain stages were reached. "
                f"Immediate containment actions are recommended.")
    elif verdict == "SUSPICIOUS":
        return (f"This email shows suspicious characteristics (score: {score}/100) "
                f"but requires additional analysis before a definitive determination. "
                f"Escalation is recommended.")
    else:
        return (f"This email appears to be legitimate (score: {score}/100). "
                f"No malicious indicators were found. "
                f"Recommend releasing from quarantine and documenting as false positive.")
