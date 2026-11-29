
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
            r"within 24 hours|account suspended|blocked today)\b",
            20,
            "Uses urgency or pressure tactics"
        ),
        (
            r"\b(otp|one time password|password|pin number|"
            r"cvv|card details|bank details|upi pin)\b",
            25,
            "Mentions sensitive credentials or financial details"
        ),
        (
            r"\b(prize|lottery|won|winner|cashback|"
            r"free gift|reward money|claim your)\b",
            15,
            "Contains prize or reward-related claims"
        ),
        (
            r"\b(verify your account|kyc update|"
            r"account will be closed|reactivate account)\b",
            20,
            "Requests account verification or threatens closure"
        ),
        (
            r"\b(send money|pay now|transfer funds|"
            r"processing fee|registration fee|refund fee)\b",
            20,
            "Requests a payment or money transfer"
        ),
        (
            r"\b(police|court|income tax|customs|"
            r"arrest warrant|legal action)\b",
            15,
            "Uses authority or legal-threat language"
        ),
        (
            r"\b(share this code|tell me your otp|"
            r"click the link|open this link)\b",
            15,
            "Encourages sharing a code or opening a link"
        ),
    ]

    for pattern, points, reason in rules:
        if re.search(pattern, text):
            score += points
            reasons.append(reason)

    urls = re.findall(r"(?:https?://|www\.)\S+", message, re.I)
    if urls:
        score += 15
        reasons.append("Contains a web link; inspect it before opening")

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
    value = raw_url.strip()
    reasons = []
    score = 0

    if not value:
        return {
            "valid": False,
            "score": 0,
            "level": "Unknown",
            "reasons": ["Please enter a URL."]
        }

    if len(value) > 2048:
        return {
            "valid": False,
            "score": 0,
            "level": "Unknown",
            "reasons": ["The URL is too long to analyze."]
        }

    # Add a scheme for parsing only. The URL is never opened.
    candidate = value if "://" in value else "https://" + value

    try:
        parsed = urlparse(candidate)
        hostname = parsed.hostname
        _ = parsed.port  # Detect malformed port values.
    except ValueError:
        return {
            "valid": False,
            "score": 0,
            "level": "Unknown",
            "reasons": ["The URL format appears invalid."]
        }

    if parsed.scheme.lower() not in ("http", "https"):
        return {
            "valid": False,
            "score": 0,
            "level": "Unknown",
            "reasons": ["Only HTTP and HTTPS URLs can be checked."]
        }

    if not hostname:
        return {
            "valid": False,
            "score": 0,
            "level": "Unknown",
            "reasons": ["No valid hostname was found."]
        }

    hostname = hostname.lower().rstrip(".")

    if parsed.username is not None or parsed.password is not None:
        score += 30
        reasons.append("Contains user information before the hostname")

    if parsed.scheme.lower() == "http":
        score += 10
        reasons.append("Uses HTTP instead of encrypted HTTPS")

    try:
        ipaddress.ip_address(hostname.strip("[]"))
        score += 25
        reasons.append("Uses an IP address instead of a domain name")
    except ValueError:
        pass

    if hostname.startswith("xn--") or ".xn--" in hostname:
        score += 25
        reasons.append("Contains an internationalized/punycode hostname")

    shorteners = {
        "bit.ly", "tinyurl.com", "t.co", "is.gd",
        "cutt.ly", "rb.gy", "shorturl.at"
    }

    if hostname in shorteners:
        score += 25
        reasons.append("Uses a URL-shortening service")

    suspicious_terms = (
        "login", "verify", "account", "secure",
        "update", "wallet", "claim", "prize", "free"
    )

    matched_terms = [term for term in suspicious_terms if term in hostname]
    if matched_terms:
        score += min(20, 10 + 5 * (len(matched_terms) - 1))
        reasons.append("Hostname contains potentially deceptive keywords")

    if hostname.count("-") >= 3:
        score += 10
        reasons.append("Hostname contains several hyphens")

    if len(hostname) > 50:
        score += 10
        reasons.append("Hostname is unusually long")

    if parsed.port and parsed.port not in (80, 443):
        score += 10
        reasons.append("Uses a non-standard web port")

    score = min(score, 100)

    if not reasons:
        reasons.append(
            "No configured URL warning patterns were detected. "
            "The URL has not been visited or verified."
        )

    return {
        "valid": True,
        "hostname": hostname,
        "score": score,
        "level": get_risk_level(score),
        "reasons": reasons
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
