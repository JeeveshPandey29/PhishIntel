"""
Phishing Email Investigation Dashboard
Flask web application for SOC analyst email investigation workflow.
"""

import os
import datetime
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from dotenv import load_dotenv

load_dotenv()

from analyzer.email_parser import parse_eml
from analyzer.threat_intel import analyze_all_iocs, check_domain_vt, check_url_vt, check_ip_abuseipdb, check_hash_vt
from analyzer.kill_chain import map_to_kill_chain
from analyzer.verdict import generate_verdict
from analyzer.mitre_attack import map_to_mitre
from analyzer.defang import defang_all_iocs

app = Flask(__name__, static_folder="static", static_url_path="")
CORS(app)  # Allow cross-origin requests from the Netlify frontend

SAMPLE_DIR = os.path.join(os.path.dirname(__file__), "sample_emails")


@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.route("/api/analyze", methods=["POST"])
def analyze_email():
    """Full investigation pipeline: parse → threat intel → kill chain → verdict → MITRE → defang."""
    eml_content = None

    if "file" in request.files:
        f = request.files["file"]
        eml_content = f.read()
    elif request.json and request.json.get("use_sample"):
        sample_path = os.path.join(SAMPLE_DIR, "phishing_sample.eml")
        with open(sample_path, "rb") as f:
            eml_content = f.read()

    if not eml_content:
        return jsonify({"error": "No email file provided"}), 400

    # Step 1: Parse the email
    parsed = parse_eml(eml_content)

    # Step 2: Run threat intelligence checks
    threat_intel = analyze_all_iocs(parsed)

    # Step 3: Map to kill chain
    kill_chain = map_to_kill_chain(parsed, threat_intel)

    # Step 4: Generate verdict
    verdict = generate_verdict(parsed, threat_intel, kill_chain)

    # Step 5: Map to MITRE ATT&CK
    mitre = map_to_mitre(parsed, threat_intel, kill_chain)

    # Step 6: Defang IOCs for safe export
    defanged = defang_all_iocs(parsed, threat_intel)

    # Remove raw HTML body from response (too large for inline display)
    body_text = parsed.get("body_text", "")
    parsed.pop("body_html", None)

    return jsonify({
        "parsed_email": parsed,
        "body_text": body_text,
        "threat_intel": threat_intel,
        "kill_chain": kill_chain,
        "verdict": verdict,
        "mitre_attack": mitre,
        "defanged_iocs": defanged,
        "analysis_timestamp": datetime.datetime.utcnow().isoformat() + "Z",
    })


@app.route("/api/parse-only", methods=["POST"])
def parse_only():
    """Quick parse without threat intel lookups (instant results)."""
    eml_content = None
    if "file" in request.files:
        eml_content = request.files["file"].read()
    elif request.json and request.json.get("use_sample"):
        sample_path = os.path.join(SAMPLE_DIR, "phishing_sample.eml")
        with open(sample_path, "rb") as f:
            eml_content = f.read()
    if not eml_content:
        return jsonify({"error": "No email file provided"}), 400
    parsed = parse_eml(eml_content)
    parsed.pop("body_html", None)
    return jsonify({"parsed_email": parsed})


@app.route("/api/check-domain", methods=["POST"])
def check_domain():
    """Check single domain via VirusTotal."""
    data = request.json
    if not data or not data.get("domain"):
        return jsonify({"error": "No domain provided"}), 400
    return jsonify(check_domain_vt(data["domain"]))


@app.route("/api/check-url", methods=["POST"])
def check_url():
    """Check single URL via VirusTotal."""
    data = request.json
    if not data or not data.get("url"):
        return jsonify({"error": "No URL provided"}), 400
    return jsonify(check_url_vt(data["url"]))


@app.route("/api/check-ip", methods=["POST"])
def check_ip():
    """Check single IP via AbuseIPDB."""
    data = request.json
    if not data or not data.get("ip"):
        return jsonify({"error": "No IP provided"}), 400
    return jsonify(check_ip_abuseipdb(data["ip"]))


@app.route("/api/check-hash", methods=["POST"])
def check_hash():
    """Check single file hash via VirusTotal."""
    data = request.json
    if not data or not data.get("hash"):
        return jsonify({"error": "No hash provided"}), 400
    return jsonify(check_hash_vt(data["hash"]))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print("\n" + "=" * 60)
    print("  PHISHING EMAIL INVESTIGATION DASHBOARD")
    print(f"  Open: http://localhost:{port}")
    print("=" * 60 + "\n")
    app.run(debug=False, host="0.0.0.0", port=port)
