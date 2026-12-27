"""
IOC Defanger
Converts live IOCs into defanged format safe for sharing in reports,
tickets, and threat intel platforms.

Examples:
  https://evil.com/path  →  hxxps://evil[.]com/path
  185.220.101.34         →  185.220.101[.]34
  user@evil.com          →  user[@]evil[.]com
"""

import re


def defang_url(url: str) -> str:
    """Defang a URL for safe display."""
    if not url:
        return url
    # Replace scheme
    result = re.sub(r'^https?', lambda m: m.group(0).replace('http', 'hxxp'), url, flags=re.I)
    # Replace dots in domain portion (before first slash after scheme)
    # Split on first slash after ://
    parts = result.split('/', 3)
    if len(parts) >= 3:
        domain_part = parts[2]
        domain_part = domain_part.replace('.', '[.]')
        parts[2] = domain_part
        result = '/'.join(parts)
    return result


def defang_ip(ip: str) -> str:
    """Defang an IP address."""
    if not ip:
        return ip
    # Replace the last dot
    parts = ip.split('.')
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}[.]{parts[3]}"
    return ip


def defang_domain(domain: str) -> str:
    """Defang a domain name."""
    if not domain:
        return domain
    return domain.replace('.', '[.]')


def defang_email(email_addr: str) -> str:
    """Defang an email address."""
    if not email_addr:
        return email_addr
    return email_addr.replace('@', '[@]').replace('.', '[.]')


def defang_all_iocs(parsed_email: dict, threat_intel: dict) -> dict:
    """
    Return a defanged copy of all IOCs for safe export/display.
    """
    defanged = {
        "urls": [],
        "domains": [],
        "ips": [],
        "emails": [],
        "hashes": []
    }

    # URLs
    for u in parsed_email.get("urls", []):
        defanged["urls"].append({
            "original": u["url"],
            "defanged": defang_url(u["url"]),
            "domain": u["domain"],
            "defanged_domain": defang_domain(u["domain"]),
        })

    # Domains from threat intel
    for d in threat_intel.get("domains", []):
        dom = d.get("domain", "")
        defanged["domains"].append({
            "original": dom,
            "defanged": defang_domain(dom),
            "malicious": d.get("malicious", 0),
        })

    # IPs from threat intel
    for ip_r in threat_intel.get("ips", []):
        ip = ip_r.get("ip", "")
        defanged["ips"].append({
            "original": ip,
            "defanged": defang_ip(ip),
            "abuse_score": ip_r.get("abuse_score", 0),
        })

    # Email addresses
    meta = parsed_email.get("metadata", {})
    for field in ["from", "reply_to", "return_path"]:
        val = meta.get(field, "")
        if val:
            defanged["emails"].append({
                "field": field,
                "original": val,
                "defanged": defang_email(val),
            })

    # File hashes (already safe, but included for completeness)
    for att in parsed_email.get("attachments", []):
        if att.get("sha256"):
            defanged["hashes"].append({
                "filename": att["filename"],
                "md5": att.get("md5", ""),
                "sha256": att.get("sha256", ""),
                "is_dangerous_type": att.get("is_dangerous_type", False),
            })

    return defanged
