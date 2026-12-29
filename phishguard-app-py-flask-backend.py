"""
PhishGuard — Intelligent Digital Fraud & Phishing Detection System (PS-01)
Deployable Flask backend: multi-layer heuristic engine + token-authenticated API.

Run:
    pip install flask flask-cors
    python app.py            # serves on http://0.0.0.0:5000
"""

from __future__ import annotations

import re
import time
import uuid
import ipaddress

from flask import Flask, request, jsonify
from flask_cors import CORS

try:
    from Levenshtein import distance as lev  # pip install python-Levenshtein
except ImportError:  # pure-python fallback
    def lev(a: str, b: str) -> int:
        m, n = len(a), len(b)
        dp = list(range(n + 1))
        for i in range(1, m + 1):
            prev, dp[0] = dp[0], i
            for j in range(1, n + 1):
                cur = dp[j]
                dp[j] = min(dp[j] + 1, dp[j - 1] + 1,
                            prev + (a[i - 1] != b[j - 1]))
                prev = cur
        return dp[n]

app = Flask(__name__)
CORS(app)

# ─────────────────────────── Reference data ───────────────────────────

BRANDS = ["paypal", "google", "amazon", "microsoft", "apple", "netflix",
          "facebook", "instagram", "whatsapp", "sbi", "hdfcbank", "icicibank",
          "axisbank", "paytm", "phonepe", "linkedin", "wellsfargo", "hsbc"]

SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "cutt.ly",
              "is.gd", "rebrand.ly", "shorturl.at", "rb.gy"]

SUSPICIOUS_TLDS = ["tk", "ml", "ga", "cf", "gq", "xyz", "top", "buzz",
                   "click", "work", "rest", "loan", "cam", "country"]

URGENT_WORDS = ["urgent", "immediately", "asap", "act now", "expires today",
                "final warning", "last chance", "within 24 hours", "deadline",
                "hurry"]

THREAT_WORDS = ["account suspended", "account locked", "unauthorized",
                "blocked", "deactivated", "verify your identity",
                "confirm your account", "suspicious activity",
                "unusual login", "limit has been exceeded",
                "your account will be closed", "legal action", "police",
                "kyc expired"]

PRIZE_WORDS = ["you have won", "lottery", "prize", "congratulations",
               "cash reward", "gift card", "kbc", "lucky draw", "crore",
               "jackpot", "inherited", "claim your reward"]

CRED_WORDS = ["otp", "one time password", "cvv", "pin", "password",
              "card number", "upi pin", "net banking", "internet banking",
              "seed phrase", "private key", "aadhaar"]

LINK_RE = re.compile(r"https?://[^\s<>\"')]+|www\.[^\s<>\"')]+", re.I)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w.-]+\.[a-z]{2,}", re.I)
MONEY_RE = re.compile(r"\b(?:rs\.?\s?|inr\s?|₹|\$|€)\s?[\d,]+(?:\.\d+)?\s?"
                      r"(?:crore|lakh|k|million)?\b", re.I)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


# ─────────────────────────── Engine helpers ───────────────────────────

def detect_input_type(text: str) -> str:
    t = text.strip()
    if re.search(r"https?://", t, re.I) and len(t.split()) <= 8:
        return "URL"
    if re.search(r"^(subject\s*:|from\s*:|dear\s+\w+,)", t, re.I | re.M):
        return "Email"
    if len(t) <= 320 and re.search(r"\b(otp|rs\.?|inr|\$\d|verify|account|link)\b", t, re.I):
        return "SMS"
    return "Email"


def extract_urls(text: str) -> list[str]:
    return [u.rstrip(".,;)") for u in LINK_RE.findall(text)]


def parse_url(raw: str):
    raw = raw.strip()
    if not re.match(r"^https?://", raw, re.I):
        raw = "http://" + raw
    # crude parse without network access
    m = re.match(r"^(https?)://([^/@?#]+)([^ ]*)$", raw, re.I)
    if not m:
        return None
    scheme, hostpart, rest = m.groups()
    hostpart = hostpart.lower()
    return {"scheme": scheme.lower(), "host": hostpart, "path": rest, "raw": raw}


def finding(layer, title, detail, severity, weight):
    return {"layer": layer, "title": title, "detail": detail,
            "severity": severity, "weight": weight}


# ─────────────────────────── Analysis layers ───────────────────────────

def analyze_url_layer(raw: str) -> list[dict]:
    f = []
    u = parse_url(raw)
    if not u:
        return [finding("URL Layer", "Unparseable URL",
                        "The link could not be parsed into a valid host/path "
                        "structure, common with malformed deceptive links.",
                        "medium", 12)]
    host = u["host"].split("@")[-1]          # strip userinfo
    parts = host.split(".")
    tld = parts[-1]
    registrable = ".".join(parts[-2:])
    path = u["path"].lower()
    full = u["raw"]

    if u["scheme"] == "http":
        f.append(finding("URL Layer", "Insecure HTTP connection",
                         f"The link uses plain HTTP instead of HTTPS. Data "
                         f"entered on such pages travels unencrypted. Host: {host}",
                         "medium", 10))
    try:
        ipaddress.ip_address(host)
        f.append(finding("URL Layer", "Raw IP address as host",
                         f"The URL points directly to IP {host} instead of a "
                         "domain name — a classic evasion used by throwaway "
                         "phishing servers.", "critical", 30))
    except ValueError:
        pass
    if host.startswith("xn--") or ".xn--" in host:
        f.append(finding("URL Layer", "Punycode / homoglyph domain",
                         f"Host {host} uses punycode (xn--), which can visually "
                         "imitate legitimate characters.", "critical", 30))
    if "@" in full.split("://", 1)[-1].split("/")[0]:
        f.append(finding("URL Layer", "Userinfo '@' trick in URL",
                         "The URL contains an '@' character. Everything before "
                         "'@' is ignored by browsers, so the visible prefix can "
                         "disguise the true destination host.", "critical", 28))
    if registrable in SHORTENERS:
        f.append(finding("URL Layer", "URL shortener hides destination",
                         f"{registrable} is a link shortener, so the real target "
                         "is hidden until you click.", "high", 20))
    if tld in SUSPICIOUS_TLDS:
        f.append(finding("URL Layer", f"High-abuse TLD (.{tld})",
                         f"The .{tld} TLD is heavily abused for phishing because "
                         "registrations are cheap or free.", "medium", 12))
    label = parts[0]
    if label.count("-") >= 2:
        f.append(finding("URL Layer", "Excessive hyphenation in subdomain",
                         f"Subdomain \"{label}\" uses {label.count('-')} hyphens — "
                         "multi-hyphen labels such as secure-login-verify are "
                         "typical of spoofed hosts.", "medium", 10))
    if len(parts) >= 5:
        f.append(finding("URL Layer", "Deeply nested subdomains",
                         f"{host} contains {len(parts)} labels. Long subdomain "
                         "chains push the real (malicious) registrable domain "
                         "out of sight.", "medium", 12))
    brand = next((b for b in BRANDS if b in host), None)
    if brand and not registrable.startswith(brand + "."):
        f.append(finding("Impersonation Layer",
                         f"Brand name \"{brand}\" outside its real domain",
                         f"The host contains \"{brand}\" but the registrable "
                         f"domain is {registrable}, which does not belong to "
                         f"{brand}. This is brand impersonation / domain spoofing.",
                         "critical", 28))
    else:
        brand = None
    for b in BRANDS:
        d = lev(registrable.split(".")[0], b)
        if 0 < d <= 2:
            f.append(finding("Impersonation Layer", f"Typosquat of \"{b}\"",
                             f"\"{registrable.split('.')[0]}\" is only {d} "
                             f"character edit(s) away from the legitimate brand "
                             f"\"{b}\" — a typosquatting / look-alike domain.",
                             "critical", 26))
            break
    if re.search(r"(login|signin|verify|secure|update|confirm|account|banking|wallet|webscr)", path):
        f.append(finding("URL Layer", "Credential-harvesting path keywords",
                         f"The path \"{u['path'].split('?')[0]}\" contains "
                         "credential-related keywords (login/verify/secure/"
                         "update), typical of phishing landing pages.",
                         "medium", 12))
    if len(full) > 100:
        f.append(finding("URL Layer", "Unusually long URL",
                         f"The URL is {len(full)} characters long. Excessive "
                         "length is used to bury the real host and confuse users.",
                         "low", 6))
    if re.search(r"%2e|%2f|%5c", full, re.I):
        f.append(finding("URL Layer", "Encoded path obfuscation",
                         "Percent-encoded separators (%2e/%2f/%5c) inside the "
                         "URL are used to obfuscate the real path from both "
                         "users and naive filters.", "high", 16))
    return f


def analyze_content_layer(text: str) -> list[dict]:
    f = []
    low = text.lower()

    def hits(words):
        return [w for w in words if w in low]

    got = hits(URGENT_WORDS)
    if got:
        f.append(finding("Content Layer", "Artificial urgency language",
                         "Pressure phrases detected: " +
                         ", ".join(f'"{w}"' for w in got) +
                         ". Urgency is the most common social-engineering lever.",
                         "high", min(20, 8 * len(got))))
    got = hits(THREAT_WORDS)
    if got:
        f.append(finding("Content Layer", "Fear / account-threat pattern",
                         "Found: " + ", ".join(f'"{w}"' for w in got) +
                         ". Threatening closure or legal action to trigger panic "
                         "is a hallmark of credential phishing.",
                         "critical", min(28, 12 * len(got))))
    got = hits(PRIZE_WORDS)
    if got:
        f.append(finding("Content Layer", "Too-good-to-be-true offer",
                         "Found: " + ", ".join(f'"{w}"' for w in got) +
                         ". Lottery / prize claims are the core of advance-fee "
                         "and lottery scams.", "high", min(24, 10 * len(got))))
    got = hits(CRED_WORDS)
    if got:
        f.append(finding("Content Layer", "Sensitive-credential request",
                         "The message asks about: " +
                         ", ".join(f'"{w}"' for w in got) +
                         ". Legitimate organisations never ask for OTPs, PINs, "
                         "CVVs or passwords by message.", "critical",
                         min(30, 12 * len(got))))
    if re.search(r"\b(dear customer|dear user|dear account holder|dear sir/madam)\b", low):
        f.append(finding("Context Layer", "Generic non-personalised greeting",
                         'Bulk greeting ("Dear Customer/User") instead of your '
                         "name — typical of mass phishing campaigns.",
                         "medium", 10))
    if re.search(r"\b(verify|confirm|validate|update)\b.{0,30}\b(account|identity|details|information|kyc)\b", low):
        f.append(finding("Content Layer", "Verification request",
                         "The message pressures you to verify/confirm account or "
                         "identity details, a standard credential-harvesting lure.",
                         "high", 14))
    if re.search(r"(click (the )?(link|here)|tap (the )?(link|here)|visit (the )?(link|site))", low):
        f.append(finding("Content Layer", "Call-to-action to click a link",
                         'Direct "click here / tap the link" instructions push '
                         "the user onto a possibly spoofed page.", "medium", 10))
    money = MONEY_RE.findall(text)
    if money:
        f.append(finding("Context Layer", "Monetary amount mentioned",
                         "Currency amounts detected (" +
                         ", ".join(m[:12] for m in money[:3]) +
                         "). Financial hooks are common in fraud messages.",
                         "medium", 8))
    if re.search(r"\.(exe|apk|scr|zip|rar|js|bat|cmd)\b", low):
        f.append(finding("Content Layer", "Executable / archive attachment",
                         "References to .exe/.apk/.zip files suggest malware "
                         "delivery rather than a normal notification.",
                         "high", 18))
    if len(low) > 400 and not re.search(r"\b(unsubscribe|opt.?out)\b", low):
        f.append(finding("Context Layer", "Long unsolicited bulk-style message",
                         "A long message with no unsubscribe option resembles "
                         "mass-mailed spam.", "low", 5))
    return f


def analyze_sender_layer(text: str) -> list[dict]:
    f = []
    m = (re.search(r"from\s*:?\s*([\w.+-]+)@([\w.-]+)", text, re.I)
         or EMAIL_RE.search(text))
    if not m:
        return f
    local, domain = m.group(1), m.group(2).lower()
    brand = next((b for b in BRANDS if b in local.lower()), None)
    if brand and brand not in domain:
        f.append(finding("Impersonation Layer", "Sender identity / domain mismatch",
                         f'Sender claims to be "{local}" but sends from {domain}, '
                         f"which is not {brand}'s real domain. Display-name "
                         "spoofing is a classic impersonation technique.",
                         "critical", 26))
    if re.search(r"\.(xyz|top|tk|ml|ga|cf|buzz|click|loan)$", domain):
        f.append(finding("Impersonation Layer", "Sender on high-abuse domain",
                         f"The sending domain {domain} uses a TLD strongly "
                         "associated with disposable spam/phishing infrastructure.",
                         "medium", 12))
    digits = sum(c.isdigit() for c in local)
    if digits >= 4:
        f.append(finding("Impersonation Layer", "Auto-generated sender address",
                         f'Sender "{local}@" contains {digits} digits, suggesting '
                         "a machine-generated address used in bulk campaigns.",
                         "low", 6))
    return f


def recommendations(verdict: str, findings: list[dict]) -> list[str]:
    rec = []
    titles = " ".join(f["title"].lower() for f in findings)
    if "credential" in titles or "otp" in titles:
        rec.append("Never share OTPs, PINs, CVVs or passwords — no legitimate "
                   "service asks for them over email or SMS.")
    if any(f["layer"] == "Impersonation Layer" for f in findings):
        rec.append("Do not trust the display name. Open the organisation's "
                   "official app or type its known web address yourself.")
    if "shortener" in titles:
        rec.append("Preview shortened links with the shortener's preview feature "
                   "before clicking, or avoid them entirely.")
    if verdict == "Malicious":
        rec.append("Do not click any links or download attachments. Report the "
                   "message to your provider's spam/phishing channel and delete it.")
    if verdict == "Suspicious":
        rec.append("Verify through an independent channel (official app, phone "
                   "number from the official website) before acting on this message.")
    if verdict == "Safe":
        rec.append("No strong phishing indicators were found, but always stay "
                   "alert with financial requests.")
    if not rec:
        rec.append("Stay cautious and verify unexpected requests through "
                   "official channels.")
    return rec


def analyze(text: str) -> dict:
    text = (text or "").strip()
    if not text:
        return {"error": "Empty input"}
    input_type = detect_input_type(text)
    urls = extract_urls(text)
    findings: list[dict] = []
    if input_type == "URL":
        findings += analyze_url_layer(text)
    else:
        for u in urls:
            findings += analyze_url_layer(u)
    findings += analyze_content_layer(text) + analyze_sender_layer(text)

    if urls and any(f["layer"] == "Impersonation Layer" for f in findings):
        findings.append(finding(
            "Context Layer", "Impersonation combined with link CTA",
            "The message both impersonates a brand and pushes a link — a "
            "high-confidence phishing indicator.", "critical", 15))

    score = min(98, sum(f["weight"] for f in findings))
    verdict = "Malicious" if score >= 65 else "Suspicious" if score >= 30 else "Safe"
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], -f["weight"]))
    return {
        "id": str(uuid.uuid4()),
        "timestamp": int(time.time() * 1000),
        "inputType": input_type,
        "input": text,
        "score": score,
        "verdict": verdict,
        "findings": findings,
        "recommendations": recommendations(verdict, findings),
    }


# ─────────────────────────── Token store ───────────────────────────
# Demo in-memory token store. Replace with a DB (SQLite/Postgres) in production.

TOKENS: dict[str, dict] = {}   # token -> {"created": ts, "scans": n}


def issue_token() -> str:
    token = "pg_" + str(uuid.uuid4())
    TOKENS[token] = {"created": time.time(), "scans": 0}
    return token


def require_token(req) -> tuple[str | None, str | None]:
    auth = req.headers.get("Authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else (
        req.headers.get("X-Access-Token") or req.args.get("token"))
    if not token:
        return None, "Missing access token. Send 'Authorization: Bearer <token>'."
    if token not in TOKENS:
        return None, "Invalid or expired access token."
    return token, None


# ─────────────────────────── API routes ───────────────────────────

@app.route("/api/token", methods=["POST"])
def api_token():
    """Issue a new user access token."""
    token = issue_token()
    return jsonify({"token": token, "note": "Store this token; use it as a Bearer token."})


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    token, err = require_token(request)
    if err:
        return jsonify({"error": err}), 401
    data = request.get_json(silent=True) or {}
    text = data.get("text", "")
    result = analyze(text)
    if "error" in result:
        return jsonify(result), 400
    TOKENS[token]["scans"] += 1
    return jsonify(result)


@app.route("/api/analyze/public", methods=["POST"])
def api_analyze_public():
    """Unauthenticated demo endpoint (rate-limit in production)."""
    data = request.get_json(silent=True) or {}
    result = analyze(data.get("text", ""))
    return (jsonify(result), 400) if "error" in result else (jsonify(result), 200)


@app.route("/api/usage", methods=["GET"])
def api_usage():
    token, err = require_token(request)
    if err:
        return jsonify({"error": err}), 401
    info = TOKENS[token]
    return jsonify({"token": token[:7] + "..." + token[-4:],
                    "created": info["created"], "scans": info["scans"]})


@app.route("/api/health", methods=["GET"])
def api_health():
    return jsonify({"status": "ok", "service": "PhishGuard", "version": "1.0.0"})


if __name__ == "__main__":
    print("PhishGuard backend running on http://0.0.0.0:5000")
    print("Get a token:  POST /api/token")
    print("Analyze:      POST /api/analyze  (Authorization: Bearer <token>)")
    app.run(host="0.0.0.0", port=5000, debug=False)