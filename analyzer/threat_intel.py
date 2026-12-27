"""
Threat Intelligence Module
Real API integrations with VirusTotal (v3) and AbuseIPDB (v2).
"""

import os
import time
import requests
import base64
from urllib.parse import quote

VT_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
ABUSE_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
VT_BASE = "https://www.virustotal.com/api/v3"
ABUSE_BASE = "https://api.abuseipdb.com/api/v2"


def check_domain_vt(domain: str) -> dict:
    """Check domain reputation via VirusTotal API v3."""
    if not VT_KEY:
        return {"error": "No VirusTotal API key configured"}
    try:
        resp = requests.get(f"{VT_BASE}/domains/{domain}",
                            headers={"x-apikey": VT_KEY}, timeout=15)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            attrs = data.get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "domain": domain,
                "reputation": attrs.get("reputation", 0),
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "total_engines": sum(stats.values()) if stats else 0,
                "categories": attrs.get("categories", {}),
                "creation_date": attrs.get("creation_date", ""),
                "registrar": attrs.get("registrar", ""),
                "whois": attrs.get("whois", "")[:500],
                "status": "success"
            }
        elif resp.status_code == 404:
            return {"domain": domain, "status": "not_found", "message": "Domain not found in VT database"}
        else:
            return {"domain": domain, "status": "error", "message": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"domain": domain, "status": "error", "message": str(e)}


def check_url_vt(url: str) -> dict:
    """Check URL reputation via VirusTotal API v3."""
    if not VT_KEY:
        return {"error": "No VirusTotal API key configured"}
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        resp = requests.get(f"{VT_BASE}/urls/{url_id}",
                            headers={"x-apikey": VT_KEY}, timeout=15)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            attrs = data.get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "url": url,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "total_engines": sum(stats.values()) if stats else 0,
                "final_url": attrs.get("last_final_url", url),
                "title": attrs.get("title", ""),
                "status": "success"
            }
        elif resp.status_code == 404:
            return {"url": url, "status": "not_found", "message": "URL not found in VT database"}
        else:
            return {"url": url, "status": "error", "message": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"url": url, "status": "error", "message": str(e)}


def check_hash_vt(file_hash: str) -> dict:
    """Check file hash reputation via VirusTotal API v3."""
    if not VT_KEY:
        return {"error": "No VirusTotal API key configured"}
    try:
        resp = requests.get(f"{VT_BASE}/files/{file_hash}",
                            headers={"x-apikey": VT_KEY}, timeout=15)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            attrs = data.get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "hash": file_hash,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "total_engines": sum(stats.values()) if stats else 0,
                "file_type": attrs.get("type_description", ""),
                "file_name": attrs.get("meaningful_name", ""),
                "status": "success"
            }
        elif resp.status_code == 404:
            return {"hash": file_hash, "status": "not_found", "message": "Hash not found in VT database"}
        else:
            return {"hash": file_hash, "status": "error", "message": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"hash": file_hash, "status": "error", "message": str(e)}


def check_ip_abuseipdb(ip: str) -> dict:
    """Check IP reputation via AbuseIPDB API v2."""
    if not ABUSE_KEY:
        return {"error": "No AbuseIPDB API key configured"}
    try:
        resp = requests.get(f"{ABUSE_BASE}/check",
                            headers={"Key": ABUSE_KEY, "Accept": "application/json"},
                            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
                            timeout=15)
        if resp.status_code == 200:
            d = resp.json().get("data", {})
            return {
                "ip": ip,
                "abuse_score": d.get("abuseConfidenceScore", 0),
                "country": d.get("countryCode", ""),
                "isp": d.get("isp", ""),
                "domain": d.get("domain", ""),
                "total_reports": d.get("totalReports", 0),
                "num_distinct_users": d.get("numDistinctUsers", 0),
                "last_reported": d.get("lastReportedAt", ""),
                "is_public": d.get("isPublic", True),
                "is_whitelisted": d.get("isWhitelisted", False),
                "usage_type": d.get("usageType", ""),
                "status": "success"
            }
        else:
            return {"ip": ip, "status": "error", "message": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"ip": ip, "status": "error", "message": str(e)}


def analyze_all_iocs(parsed_email: dict) -> dict:
    """Run threat intel checks on all extracted IOCs from parsed email."""
    results = {"domains": [], "urls": [], "ips": [], "hashes": []}

    # Check domains
    domains_seen = set()
    for url_info in parsed_email.get("urls", []):
        d = url_info.get("domain", "")
        if d and d not in domains_seen:
            domains_seen.add(d)
            results["domains"].append(check_domain_vt(d))
            time.sleep(15)  # Respect VT rate limit (4/min)

    # Check URLs (limit to first 3 to avoid rate limits)
    for url_info in parsed_email.get("urls", [])[:3]:
        u = url_info.get("url", "")
        if u:
            results["urls"].append(check_url_vt(u))
            time.sleep(15)

    # Check IPs from received chain
    ips_seen = set()
    for hop in parsed_email.get("received_chain", []):
        ip = hop.get("ip_address", "")
        if ip and ip not in ips_seen and not ip.startswith(("10.", "192.168.", "172.")):
            ips_seen.add(ip)
            results["ips"].append(check_ip_abuseipdb(ip))
            time.sleep(1)

    # Check attachment hashes
    for att in parsed_email.get("attachments", []):
        h = att.get("sha256", "")
        if h:
            results["hashes"].append(check_hash_vt(h))
            time.sleep(15)

    return results
