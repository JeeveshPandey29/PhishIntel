"""
Email Parser Module
Parses .eml files and extracts all investigation-relevant data.
"""

import email
import email.policy
import re
import hashlib
from email import message_from_bytes
from html.parser import HTMLParser
from urllib.parse import urlparse


class LinkExtractor(HTMLParser):
    """Extract all href links from HTML content."""
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            for attr_name, attr_value in attrs:
                if attr_name == 'href' and attr_value:
                    self.links.append(attr_value)


def parse_eml(file_content: bytes) -> dict:
    """Parse a .eml file and return structured investigation data."""
    msg = message_from_bytes(file_content, policy=email.policy.default)
    result = {
        "metadata": _extract_metadata(msg),
        "authentication": _extract_authentication(msg),
        "received_chain": _extract_received_chain(msg),
        "urls": _extract_urls(msg),
        "attachments": _extract_attachments(msg),
        "body_text": _extract_body(msg, prefer_html=False),
        "body_html": _extract_body(msg, prefer_html=True),
        "raw_headers": [{"name": k, "value": v} for k, v in msg.items()],
        "suspicious_indicators": []
    }
    result["suspicious_indicators"] = _detect_suspicious(result)
    return result


def _extract_metadata(msg) -> dict:
    from_addr = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    return {
        "from": from_addr, "to": msg.get("To", ""),
        "subject": msg.get("Subject", ""), "date": msg.get("Date", ""),
        "reply_to": reply_to, "return_path": return_path,
        "message_id": msg.get("Message-ID", ""),
        "x_mailer": msg.get("X-Mailer", ""),
        "content_type": msg.get_content_type(),
        "from_domain": _domain(from_addr),
        "reply_to_domain": _domain(reply_to),
        "return_path_domain": _domain(return_path),
    }


def _domain(email_str):
    m = re.search(r'@([\w.-]+)', email_str)
    return m.group(1) if m else ""


def _extract_authentication(msg) -> dict:
    auth = msg.get("Authentication-Results", "")
    return {
        "raw": auth,
        "spf": _parse_auth(auth, "spf"),
        "dkim": _parse_auth(auth, "dkim"),
        "dmarc": _parse_auth(auth, "dmarc"),
    }


def _parse_auth(header, proto):
    if not header:
        return {"status": "not_found", "details": "No Authentication-Results header", "is_pass": False, "is_fail": False}
    m = re.search(rf'{proto}=(\w+)', header.lower())
    if m:
        s = m.group(1)
        return {"status": s, "details": "", "is_pass": s == "pass", "is_fail": s in ("fail", "softfail", "hardfail")}
    return {"status": "not_found", "details": f"No {proto.upper()} result found", "is_pass": False, "is_fail": False}


def _extract_received_chain(msg) -> list:
    headers = msg.get_all("Received", [])
    chain = []
    for i, h in enumerate(headers):
        hop = {"raw": h.strip(), "hop_number": len(headers) - i, "from_server": "", "by_server": "", "ip_address": "", "timestamp": ""}
        fm = re.search(r'from\s+(\S+)', h, re.I)
        if fm: hop["from_server"] = fm.group(1)
        bm = re.search(r'by\s+(\S+)', h, re.I)
        if bm: hop["by_server"] = bm.group(1)
        ip = re.findall(r'\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]', h)
        if ip: hop["ip_address"] = ip[0]
        ts = re.search(r';\s*(.+)$', h)
        if ts: hop["timestamp"] = ts.group(1).strip()
        chain.append(hop)
    return chain


def _extract_urls(msg) -> list:
    urls = set()
    for prefer in (True, False):
        body = _extract_body(msg, prefer_html=prefer)
        if body:
            if prefer:
                ext = LinkExtractor()
                try:
                    ext.feed(body)
                    urls.update(l for l in ext.links if l.startswith(('http://', 'https://')))
                except Exception:
                    pass
            urls.update(re.findall(r'https?://[^\s<>"\']+', body))
    parsed = []
    for u in urls:
        p = urlparse(u)
        parsed.append({"url": u, "domain": p.netloc, "scheme": p.scheme, "path": p.path})
    return parsed


def _extract_attachments(msg) -> list:
    atts = []
    dangerous = {'.exe','.bat','.cmd','.com','.scr','.pif','.js','.vbs','.wsf','.ps1','.msi','.doc','.docm','.xls','.xlsm','.ppt','.pptm','.zip','.rar','.7z','.iso','.img','.hta','.lnk','.rtf'}
    for part in msg.walk():
        cd = str(part.get("Content-Disposition", ""))
        if "attachment" in cd:
            fn = part.get_filename() or "unknown"
            c = part.get_payload(decode=True)
            ext = '.' + fn.rsplit('.', 1)[-1].lower() if '.' in fn else ''
            atts.append({
                "filename": fn, "content_type": part.get_content_type(),
                "size_bytes": len(c) if c else 0,
                "md5": hashlib.md5(c).hexdigest() if c else "",
                "sha256": hashlib.sha256(c).hexdigest() if c else "",
                "is_dangerous_type": ext in dangerous,
            })
    return atts


def _extract_body(msg, prefer_html=False) -> str:
    if msg.is_multipart():
        target = "text/html" if prefer_html else "text/plain"
        for part in msg.walk():
            if part.get_content_type() == target:
                p = part.get_payload(decode=True)
                if p: return p.decode('utf-8', errors='replace')
    else:
        p = msg.get_payload(decode=True)
        if p: return p.decode('utf-8', errors='replace')
    return ""


def _detect_suspicious(data) -> list:
    indicators = []
    m = data["metadata"]
    a = data["authentication"]
    # From vs Reply-To mismatch
    if m["reply_to"] and m["from"] and m["from_domain"] != m["reply_to_domain"] and m["reply_to_domain"]:
        indicators.append({"type": "header_mismatch", "severity": "high", "title": "From / Reply-To Domain Mismatch",
            "description": f"From '{m['from_domain']}' differs from Reply-To '{m['reply_to_domain']}'."})
    # From vs Return-Path mismatch
    if m["return_path"] and m["from"] and m["from_domain"] != m["return_path_domain"] and m["return_path_domain"]:
        indicators.append({"type": "header_mismatch", "severity": "medium", "title": "From / Return-Path Mismatch",
            "description": f"From '{m['from_domain']}' differs from Return-Path '{m['return_path_domain']}'."})
    # Auth failures
    for proto in ["spf", "dkim", "dmarc"]:
        r = a.get(proto, {})
        if r.get("is_fail"):
            indicators.append({"type": "auth_failure", "severity": "critical" if proto == "dmarc" else "high",
                "title": f"{proto.upper()} Failed", "description": f"{proto.upper()} returned '{r['status']}'."})
        elif r.get("status") == "not_found":
            indicators.append({"type": "auth_missing", "severity": "medium", "title": f"{proto.upper()} Missing",
                "description": f"No {proto.upper()} result found in headers."})
    # Lookalike domains
    for pat, brand in [(r'micros[o0]ft','microsoft'),(r'g[o0]{2}gle','google'),(r'amaz[o0]n','amazon'),(r'paypa[l1]','paypal')]:
        if re.search(pat, m.get("from_domain",""), re.I) and brand not in m.get("from_domain","").lower():
            indicators.append({"type": "lookalike_domain", "severity": "critical", "title": f"Lookalike Domain ({brand})",
                "description": f"Domain '{m['from_domain']}' impersonates '{brand}'."})
    # Dangerous attachments
    for att in data.get("attachments", []):
        if att["is_dangerous_type"]:
            indicators.append({"type": "dangerous_attachment", "severity": "critical", "title": f"Dangerous: {att['filename']}",
                "description": f"File type '{att['content_type']}' is commonly used in attacks."})
    # Urgency keywords
    keywords = ['urgent','immediate','action required','verify','suspend','expire','unauthorized','confirm','security alert','locked','password','compromised']
    subj = m.get("subject","").lower()
    for kw in keywords:
        if kw in subj:
            indicators.append({"type": "urgency_language", "severity": "medium", "title": f"Urgency in Subject",
                "description": f"Subject contains '{kw}' — common in social engineering."})
            break
    return indicators
