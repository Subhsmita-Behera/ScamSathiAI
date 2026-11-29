
from flask import Flask, render_template, request, jsonify
import sqlite3
import re
import ipaddress
from urllib.parse import urlparse
from datetime import datetime, timezone
from pathlib import Path

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "scamsathi.db"


# ---------------- DATABASE ----------------

def get_db():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with get_db() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                input_text TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                explanation TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)


def save_scan(scan_type, input_text, score, level, reasons):
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    with get_db() as connection:
        cursor = connection.execute("""
            INSERT INTO scans
            (scan_type, input_text, risk_score, risk_level,
             explanation, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            scan_type,
            input_text[:2000],
            score,
            level,
            " | ".join(reasons),
            created_at
        ))
        return cursor.lastrowid, created_at


# ---------------- RISK SCORING ----------------

def get_risk_level(score):
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def analyze_message(message):
    text = message.lower()
    score = 0
    reasons = []

    rules = [
        (
            r"\b(urgent|immediately|act now|final warning|"
            r"within 24 hours|account suspended|blocked today|"
            r"last chance|expires today)\b",
            15,
            "Uses urgency or pressure tactics"
        ),
        (
            r"\b(otp|one time password|verification code|"
            r"upi pin|cvv|card details|bank details|"
            r"internet banking password|atm pin)\b",
            25,
            "Mentions sensitive credentials or financial details"
        ),
        (
            r"\b(share|send|tell|provide|reveal|confirm)\b"
            r".{0,35}\b(otp|password|upi pin|cvv|pin number|"
            r"verification code)\b",
            25,
            "May be asking you to disclose a secret code or credential"
        ),
        (
            r"\b(prize|lottery|lucky winner|won a reward|"
            r"free gift|claim your reward|cashback|"
            r"jackpot|you have been selected)\b",
            20,
            "Contains a prize or reward claim often used in scams"
        ),
        (
            r"\b(verify your account|kyc update|"
            r"account will be closed|reactivate account|"
            r"update pan|update aadhaar|account blocked)\b",
            20,
            "Uses account verification or account-closure pressure"
        ),
        (
            r"\b(send money|pay now|transfer funds|"
            r"processing fee|registration fee|refund fee|"
            r"pay to receive|advance payment|urgent payment)\b",
            20,
            "Requests payment or a money transfer"
        ),
        (
            r"\b(police|court|income tax|customs|"
            r"arrest warrant|legal action|digital arrest|"
            r"police case|criminal case)\b",
            20,
            "Uses authority or legal-threat language"
        ),
        (
            r"\b(share this code|tell me your otp|"
            r"click the link|open this link|"
            r"click here to verify|login immediately)\b",
            15,
            "Encourages risky code sharing, link opening, or login"
        ),
        (
            r"\b(job offer|work from home|daily income|"
            r"earn money easily|guaranteed income|"
            r"no experience required|pay for job|"
            r"job registration fee|selection fee)\b",
            15,
            "Contains a job or income claim that may warrant verification"
        ),
        (
            r"\b(impersonating|pretending to be|"
            r"customer care number|remote access app|"
            r"install anydesk|install teamviewer)\b",
            20,
            "Mentions impersonation or potentially risky remote access"
        ),
        (
            r"\b(refund approved|claim refund|"
            r"receive money|collect payment|"
            r"scan qr to receive|enter upi pin to receive)\b",
            20,
            "Contains a refund or payment instruction that needs verification"
        ),
    ]

    for pattern, points, reason in rules:
        if re.search(pattern, text):
            score += points
            if reason not in reasons:
                reasons.append(reason)

    # A link is a warning sign, not proof of a scam.
    urls = re.findall(r"(?:https?://|www\.)\S+", message, re.I)
    if urls:
        score += 15
        reasons.append(
            "Contains a web link; verify its destination before opening"
        )

    score = min(score, 100)

    if not reasons:
        reasons.append(
            "No configured warning patterns were detected; "
            "this does not guarantee the message is safe"
        )

    return {
        "score": score,
        "level": get_risk_level(score),
        "reasons": reasons
    }




   
# ---------------- URL ANALYSIS ----------------

def analyze_url(raw_url):
    """Analyze URL structure using local heuristics only.
    Does not visit the URL or verify it against a live threat database.
    """
    import ipaddress
    import re
    from urllib.parse import urlparse

    def invalid(reason):
        return {
            "valid": False,
            "hostname": "",
            "score": 0,
            "level": "Unknown",
            "reasons": [reason],
        }

    if not isinstance(raw_url, str) or not raw_url.strip():
        return invalid("Please enter a URL.")

    value = raw_url.strip()

    if len(value) > 2048:
        return invalid("The URL is too long to analyze.")

    if any(ch.isspace() or ord(ch) < 32 for ch in value):
        return invalid("The URL contains whitespace or control characters.")

    # Add HTTPS for parsing when the user omitted a scheme.
    candidate = value if "://" in value else "https://" + value

    try:
        parsed = urlparse(candidate)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return invalid("The URL format or port appears invalid.")

    if scheme not in ("http", "https"):
        return invalid("Only HTTP and HTTPS URLs can be checked.")

    if not hostname:
        return invalid("No valid hostname was found.")

    hostname = hostname.lower().rstrip(".")

    # Normalize internationalized domain names for analysis.
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return invalid("The hostname could not be normalized safely.")

    score = 0
    reasons = []

    def flag(points, message):
        nonlocal score
        score += points
        reasons.append(message)

    # A URL such as https://trusted.example@evil.example
    # actually points to evil.example.
    if parsed.username is not None or parsed.password is not None:
        flag(
            30,
            "Contains user information before the hostname; "
            "this can disguise the actual destination."
        )

    if scheme == "http":
        flag(10, "Uses HTTP instead of encrypted HTTPS.")

    is_ip = False
    try:
        ipaddress.ip_address(ascii_hostname.strip("[]"))
        is_ip = True
    except ValueError:
        pass

    if is_ip:
        flag(25, "Uses an IP address instead of a domain name.")

    if "xn--" in ascii_hostname:
        flag(
            20,
            "Contains a punycode hostname; check carefully for lookalike characters."
        )

    shorteners = {
        "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly",
        "rb.gy", "shorturl.at", "ow.ly", "buff.ly", "rebrand.ly",
        "bitly.com", "lnkd.in", "soo.gd", "s.id"
    }

    if ascii_hostname in shorteners:
        flag(
            25,
            "Uses a URL-shortening service that hides the final destination."
        )

    labels = ascii_hostname.split(".")

    if not is_ip and (
        len(labels) < 2
        or any(not label for label in labels)
        or any(
            len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not re.fullmatch(r"[a-z0-9-]+", label)
            for label in labels
        )
    ):
        flag(15, "Hostname has an unusual domain structure.")

    if len(ascii_hostname) > 50:
        flag(10, "Hostname is unusually long.")

    if ascii_hostname.count("-") >= 3:
        flag(10, "Hostname contains several hyphens.")

    # Multiple subdomains can be used to make a misleading hostname.
    if len(labels) >= 5 and not is_ip:
        flag(10, "Hostname contains many subdomain labels.")

    host_terms = (
        "login", "verify", "secure", "account",
        "wallet", "claim", "prize", "free"
    )
    matched_host_terms = [term for term in host_terms if term in ascii_hostname]

    if matched_host_terms:
        flag(
            min(20, 10 + 5 * (len(matched_host_terms) - 1)),
            "Hostname contains potentially deceptive keywords."
        )

    path_terms = (
        "login", "verify", "password", "credential", "reset",
        "banking", "wallet", "otp", "kyc", "payment", "confirm-account"
    )
    path_lower = parsed.path.lower()

    if any(term in path_lower for term in path_terms):
        flag(
            15,
            "URL path contains account or credential-related keywords."
        )

    # The user-information check above already covers '@'.
    # Do not add a second score for the same feature.

    if port is not None and port not in (80, 443):
        flag(10, "Uses a non-standard web port.")

    if "%" in parsed.path or "%" in parsed.query:
        flag(
            5,
            "Contains percent-encoded characters; inspect the destination carefully."
        )

    score = min(score, 100)

    if not reasons:
        reasons.append(
            "No configured URL warning patterns were detected. "
            "This does not prove the URL is safe; it has not been visited "
            "or checked against a live threat database."
        )

    level = get_risk_level(score)

    return {
        "valid": True,
        "hostname": ascii_hostname,
        "score": score,
        "level": level,
        "reasons": reasons,
        "analysis_type": "local_heuristics",
        "checked_live_reputation": False,
    }

# ---------------- WEB PAGE ----------------

@app.route("/")
def home():
    return render_template("index.html")


# ---------------- MESSAGE API ----------------

@app.route("/api/analyze-message", methods=["POST"])
def analyze_message_api():
    data = request.get_json(silent=True) or {}
    message = data.get("message", "")

    if not isinstance(message, str) or not message.strip():
        return jsonify({"error": "Please enter a message to analyze."}), 400

    if len(message) > 10000:
        return jsonify({"error": "Message must be under 10,000 characters."}), 400

    result = analyze_message(message)
    scan_id, created_at = save_scan(
        "Message", message, result["score"],
        result["level"], result["reasons"]
    )

    result.update({"id": scan_id, "created_at": created_at})
    return jsonify(result)


# ---------------- URL API ----------------

@app.route("/api/check-url", methods=["POST"])
def check_url_api():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "")

    if not isinstance(url, str) or not url.strip():
        return jsonify({"error": "Please enter a URL to check."}), 400

    result = analyze_url(url)

    if not result["valid"]:
        return jsonify(result), 400

    scan_id, created_at = save_scan(
        "URL", url, result["score"],
        result["level"], result["reasons"]
    )

    result.update({"id": scan_id, "created_at": created_at})
    return jsonify(result)


# ---------------- HISTORY API ----------------

@app.route("/api/history", methods=["GET"])
def history_api():
    with get_db() as connection:
        rows = connection.execute("""
            SELECT id, scan_type, input_text, risk_score,
                   risk_level, explanation, created_at
            FROM scans
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

    return jsonify([
        {
            "id": row["id"],
            "type": row["scan_type"],
            "input": row["input_text"],
            "score": row["risk_score"],
            "level": row["risk_level"],
            "reasons": row["explanation"].split(" | "),
            "created_at": row["created_at"]
        }
        for row in rows
    ])


@app.route("/api/history/<int:scan_id>", methods=["DELETE"])
def delete_history_item(scan_id):
    with get_db() as connection:
        cursor = connection.execute(
            "DELETE FROM scans WHERE id = ?", (scan_id,)
        )

    if cursor.rowcount == 0:
        return jsonify({"error": "Scan not found."}), 404

    return jsonify({"message": "Scan deleted."})


@app.route("/api/history", methods=["DELETE"])
def clear_history():
    with get_db() as connection:
        connection.execute("DELETE FROM scans")

    return jsonify({"message": "Scan history cleared."})


# ---------------- ANALYTICS API ----------------

@app.route("/api/stats", methods=["GET"])
def stats_api():
    with get_db() as connection:
        total = connection.execute(
            "SELECT COUNT(*) FROM scans"
        ).fetchone()[0]

        levels = connection.execute("""
            SELECT risk_level, COUNT(*) AS count
            FROM scans
            GROUP BY risk_level
        """).fetchall()

        types = connection.execute("""
            SELECT scan_type, COUNT(*) AS count
            FROM scans
            GROUP BY scan_type
        """).fetchall()

        recent = connection.execute("""
            SELECT id, scan_type, risk_score, risk_level, created_at
            FROM scans
            ORDER BY id DESC
            LIMIT 7
        """).fetchall()

    risk_counts = {"Low": 0, "Medium": 0, "High": 0}
    for row in levels:
        risk_counts[row["risk_level"]] = row["count"]

    type_counts = {"Message": 0, "URL": 0}
    for row in types:
        type_counts[row["scan_type"]] = row["count"]

    return jsonify({
        "total_scans": total,
        "risk_counts": risk_counts,
        "type_counts": type_counts,
        "recent_scans": [
            {
                "id": row["id"],
                "type": row["scan_type"],
                "score": row["risk_score"],
                "level": row["risk_level"],
                "created_at": row["created_at"]
            }
            for row in recent
        ]
    })


# ---------------- START APPLICATION ----------------

init_db()

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
