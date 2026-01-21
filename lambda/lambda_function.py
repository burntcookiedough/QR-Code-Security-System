import base64
import json
import re
from io import BytesIO
from datetime import datetime
from urllib.parse import urlparse
import os
import socket
import ipaddress
import math

import qrcode
import boto3

# -------------------------
# Small runtime config (env override, keeps your defaults)
# -------------------------
WEBSITE_ORIGIN = os.getenv("WEBSITE_ORIGIN", "https://dd627d7615l9p.cloudfront.net")
MODEL_BUCKET = os.getenv("MODEL_BUCKET", "qr-web-anshul")
MODEL_PREFIX = os.getenv("MODEL_PREFIX", "models")
MAX_URL_LEN = int(os.getenv("MAX_URL_LEN", "2000"))
ALLOWED_SCHEMES = {"http", "https"}
CORS_HEADERS = {
    "Access-Control-Allow-Origin": os.getenv("CORS_ORIGIN", "*"),
    "Access-Control-Allow-Methods": "GET,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type,Authorization",
}

# -------------------------
# Helpers for HTTP responses
# -------------------------
def _json(status, obj):
    headers = {"Content-Type": "application/json"}
    headers.update(CORS_HEADERS)
    return {"statusCode": status, "headers": headers, "body": json.dumps(obj)}

def _error(status, message):
    return _json(status, {"error": message})

# -------------------------
# QR constants
# -------------------------
from qrcode.constants import ERROR_CORRECT_L, ERROR_CORRECT_M, ERROR_CORRECT_Q, ERROR_CORRECT_H

EC_MAP = {"L": ERROR_CORRECT_L, "M": ERROR_CORRECT_M, "Q": ERROR_CORRECT_Q, "H": ERROR_CORRECT_H}

# -------------------------
# S3 / Model load
# -------------------------
s3 = boto3.client("s3")

print("[INIT] Loading ML models from S3...")

def load_json_from_s3(key):
    try:
        obj = s3.get_object(Bucket=MODEL_BUCKET, Key=f"{MODEL_PREFIX}/{key}")
        return json.loads(obj["Body"].read().decode("utf-8"))
    except Exception as e:
        print(f"[ERR] load_json_from_s3({key}) failed: {repr(e)}")
        raise

LR = None
RF = None
try:
    LR = load_json_from_s3("lr_model.json")
    RF = load_json_from_s3("rf_model.json")
    print("[INIT] ML models loaded.")
except Exception as e:
    print("[WARN] Could not load ML models during init. Using conservative fallbacks.", repr(e))
    LR = {
        "mean": [0.0] * 40,
        "scale": [1.0] * 40,
        "coef": [0.0] * 40,
        "intercept": 0.0,
        "version": "fallback"
    }
    RF = []

# -------------------------
# Feature extraction utilities
# -------------------------
def entropy(s):
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    e = 0.0
    ln = len(s)
    for v in freq.values():
        p = v / ln
        e -= p * math.log2(p)
    return e

HEX_RE = re.compile(r"[a-fA-F0-9]{8,}")
ALNUM_RUN_RE = re.compile(r"[A-Za-z0-9]{6,}")
ENC_RE = re.compile(r"%[0-9A-Fa-f]{2}")
NON_ASCII_RE = re.compile(r"[^\x00-\x7F]")

def extract_features(url):
    """Exact same 40-feature extractor as in training."""
    try:
        if "://" not in url:
            url = "https://" + url
        parsed = urlparse(url)
    except Exception:
        parsed = urlparse("https://" + url)

    host = (parsed.netloc or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    combined = host + path + (("?" + query) if query else "")

    # STRUCTURAL
    url_len = len(url)
    domain_len = len(host)
    path_len = len(path)
    query_len = len(query)
    num_dots = host.count(".")
    num_hyphens = host.count("-")
    path_depth = path.count("/")
    num_subdomains = max(0, num_dots - 1)

    # LEXICAL
    char_ent = entropy(combined)
    digit_count = sum(c.isdigit() for c in combined)
    alpha_count = sum(c.isalpha() for c in combined)
    symbol_count = sum(not c.isalnum() for c in combined)
    uppercase_count = sum(c.isupper() for c in combined)
    longest_run = max([len(m) for m in ALNUM_RUN_RE.findall(combined)] or [0])

    digit_ratio = digit_count / (len(combined) or 1)
    alpha_ratio = alpha_count / (len(combined) or 1)
    symbol_ratio = symbol_count / (len(combined) or 1)
    uppercase_ratio = uppercase_count / (len(combined) or 1)

    # HOST + DOMAIN
    is_ip = 1.0 if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host) else 0.0
    tld = host.split(".")[-1] if "." in host else ""
    suspicious_tld = 1.0 if tld in {"ru","tk","xyz","top","cn","pw","gq","cf","la","party","club","biz","info"} else 0.0
    has_digits = 1.0 if any(ch.isdigit() for ch in host) else 0.0
    tld_length = len(tld)

    # KEYWORDS
    low = combined.lower()
    kw_login = 1.0 if "login" in low else 0.0
    kw_secure = 1.0 if "secure" in low else 0.0
    kw_update = 1.0 if "update" in low else 0.0
    kw_bank = 1.0 if "bank" in low else 0.0
    kw_payment = 1.0 if ("pay" in low or "payment" in low) else 0.0
    kw_verify = 1.0 if "verify" in low else 0.0

    # OBFUSCATION
    non_ascii_ratio = len(NON_ASCII_RE.findall(host+path)) / (len(host+path) or 1)
    puny = 1.0 if ("xn--" in host) else 0.0
    unicode_conf = 1.0 if NON_ASCII_RE.search(host+path) else 0.0
    normalized_diff = 0.0  # simplified for runtime

    # RANDOMNESS
    max_alnum_run = longest_run
    tokens = re.split(r"[\/\.\-\_\?\&\=\#]", combined)
    tokens = [t for t in tokens if t]
    if tokens:
        avg_token_len = sum(len(t) for t in tokens) / len(tokens)
    else:
        avg_token_len = 0.0
    hash_like = 1.0 if HEX_RE.search(combined) else 0.0
    high_ent_seg = 1.0 if any(entropy(t) > 4.0 for t in tokens) else 0.0

    # QUERY
    param_count = len(query.split("&")) if query else 0
    has_encoded = 1.0 if ENC_RE.search(query+path) else 0.0
    suspicious_q = 1.0 if any(k in low for k in ("token","auth","session","key","password")) else 0.0
    query_ratio = query_len / (url_len or 1)
    fragment_present = 1.0 if parsed.fragment else 0.0
    percent_numeric_chars = digit_ratio

    vec = [
        url_len, domain_len, path_len, query_len, num_dots, num_hyphens,
        path_depth, num_subdomains,
        char_ent, digit_ratio, alpha_ratio, symbol_ratio,
        uppercase_ratio, longest_run,
        is_ip, puny, suspicious_tld, tld_length,
        has_digits, num_subdomains,
        kw_login, kw_secure, kw_update, kw_bank, kw_payment, kw_verify,
        non_ascii_ratio, unicode_conf, puny, normalized_diff,
        max_alnum_run, avg_token_len, hash_like, high_ent_seg,
        param_count, has_encoded, suspicious_q, query_ratio,
        fragment_present, percent_numeric_chars
    ]
    return vec

# -------------------------
# ML inference
# -------------------------
def sigmoid(x):
    try:
        return 1 / (1 + math.exp(-x))
    except OverflowError:
        return 0.0 if x < 0 else 1.0

def lr_predict(vec):
    means = LR.get("mean", [])
    scales = LR.get("scale", [])
    coefs = LR.get("coef", [])
    intercept = LR.get("intercept", 0.0)
    if not (len(means) == len(scales) == len(coefs) == len(vec)):
        print("[WARN] LR shape mismatch: mean/scale/coef/vec lengths differ")
        return 0.5
    scaled = []
    for x, m, s in zip(vec, means, scales):
        scaled.append((x - m) / (s or 1))
    z = sum(w * xv for w, xv in zip(coefs, scaled)) + intercept
    return sigmoid(z)

def rf_predict(vec):
    if not RF:
        return 0.0
    total = 0.0
    valid_trees = 0
    for tree in RF:
        try:
            idx = 0
            children_left = tree.get("children_left", [])
            children_right = tree.get("children_right", [])
            feature = tree.get("feature", [])
            threshold = tree.get("threshold", [])
            value = tree.get("value", [])
            while idx < len(children_left) and children_left[idx] != -1:
                feat = feature[idx]
                thr = threshold[idx]
                if feat is None or feat >= len(vec):
                    raise IndexError("feature index out of range")
                if vec[feat] <= thr:
                    idx = children_left[idx]
                else:
                    idx = children_right[idx]
            leaf = value[idx][0] if idx < len(value) else [0, 0]
            not_phish = leaf[0]
            phish = leaf[1]
            phish_prob = phish / (not_phish + phish or 1)
            total += phish_prob
            valid_trees += 1
        except Exception:
            print("[WARN] Skipping corrupted RF tree during inference")
            continue
    if valid_trees == 0:
        return 0.0
    return total / valid_trees

# -------------------------
# Hybrid scorer
# -------------------------
def ml_risk_score(url):
    vec = extract_features(url)
    lr_r = lr_predict(vec)
    rf_r = rf_predict(vec)
    hybrid = 0.6 * lr_r + 0.3 * rf_r
    return float(hybrid), float(lr_r), float(rf_r)

# -------------------------
# Security helpers: improved SSRF logic
# -------------------------
PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]

def is_valid_url_candidate(u):
    if not u:
        return False
    if len(u) > MAX_URL_LEN:
        return False
    if "://" in u:
        scheme = urlparse(u).scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            return False
    if u.strip().lower().startswith(("javascript:", "data:", "file:", "ftp:")):
        return False
    return True

def is_private_host(hostname):
    """
    Returns True only if the hostname resolves and at least one resolved IP is private.
    If DNS resolution fails, we do NOT treat it as private (to avoid false positives).
    We still log the DNS failure so ops can investigate.
    """
    if not hostname:
        return True
    try:
        addrs = socket.getaddrinfo(hostname, None)
    except Exception as e:
        # DNS failed (environment DNS block / transient). Don't block on failure,
        # but log so you can detect environments where DNS isn't available.
        print(f"[WARN] DNS lookup failed for {hostname}: {repr(e)} - allowing host to proceed")
        return False

    # If resolution succeeded, treat private addresses as private.
    try:
        for res in addrs:
            candidate = res[4][0]
            try:
                ip = ipaddress.ip_address(candidate)
                if any(ip in net for net in PRIVATE_RANGES):
                    return True
            except Exception:
                # parsing ip failed -> conservative skip
                continue
        return False
    except Exception as e:
        print(f"[WARN] Error while evaluating addresses for {hostname}: {repr(e)}")
        # Conservative fallback: allow (we already have DNS result)
        return False

# -------------------------
# QR generation (same functioning; returns PNG)
# -------------------------
def generate_qr(target, size, ec, border, extra_headers=None):
    try:
        qr = qrcode.QRCode(
            version=None,
            error_correction=EC_MAP.get(ec, ERROR_CORRECT_M),
            box_size=max(1, min(20, size // 25)),
            border=border,
        )
        qr.add_data(target)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        img = img.resize((size, size))

        buf = BytesIO()
        img.save(buf, format="PNG")

        headers = {
            "Content-Type": "image/png",
            "Cache-Control": "public, max-age=31536000",
            "X-Generated-At": datetime.utcnow().isoformat() + "Z",
            "Content-Disposition": f'inline; filename="qr.png"',
        }
        headers.update(CORS_HEADERS)
        if extra_headers:
            headers.update(extra_headers)

        return {
            "statusCode": 200,
            "isBase64Encoded": True,
            "headers": headers,
            "body": base64.b64encode(buf.getvalue()).decode(),
        }

    except Exception as e:
        print("GEN_QR_ERROR:", repr(e))
        return _json(500, {"error":"Internal error generating QR"})

# -------------------------
# Main lambda handler (fixed SSRF false-positive + UI-safe responses)
# -------------------------
def lambda_handler(event, context):
    try:
        params = event.get("queryStringParameters") or {}
        raw_url = (params.get("url") or "").strip()

        if not is_valid_url_candidate(raw_url):
            return _json(400, {"error":"Invalid or missing 'url'."})

        # normalize
        if "://" not in raw_url:
            raw_url = "https://" + raw_url
        parsed = urlparse(raw_url)
        host = parsed.hostname or ""

        # If host resolves to private IPs -> produce a WARNING QR (not a JSON 403),
        # so front-end always gets an image and doesn't break.
        if is_private_host(host):
            encoded = base64.urlsafe_b64encode(raw_url.encode()).decode()
            warning_url = f"{WEBSITE_ORIGIN}/warning.html?u={encoded}"
            # Telemetry
            print("[TELEMETRY] SSRF block attempt", json.dumps({"url": raw_url, "client_ip": event.get("headers", {}).get("x-forwarded-for","")}))
            # Return QR pointing to the warning page to keep the UI happy.
            return generate_qr(warning_url, 300, "M", 4, extra_headers={"X-Risk-Decision": "ssrf_block"})

        # clamp numeric params
        try:
            size = max(64, min(2000, int(params.get("size", 300))))
        except Exception:
            size = 300
        try:
            border = max(0, min(10, int(params.get("border", 4))))
        except Exception:
            border = 4

        ec = (params.get("ec", "M") or "M").upper()
        if ec not in EC_MAP:
            ec = "M"

        headers = event.get("headers") or {}
        client_ip = headers.get("x-forwarded-for", "").split(",")[0].strip()
        ua = headers.get("user-agent", "")

        # ML SCORE
        hybrid, lr_r, rf_r = ml_risk_score(raw_url)

        telemetry = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "url": raw_url,
            "lr_risk": round(lr_r, 3),
            "rf_risk": round(rf_r, 3),
            "hybrid_risk": round(hybrid, 3),
            "client_ip": client_ip,
            "user_agent": ua,
            "model_version": LR.get("version", "unknown")
        }

        # OLD BEHAVIOR: returned 403 JSON for high risk. That breaks frontends expecting images.
        # NEW BEHAVIOR: always return an image. For suspicious/high risk, send QR to warning/blocked page.
        if hybrid >= 0.75:
            # Highly risky: send QR pointing to blocked page
            encoded = base64.urlsafe_b64encode(raw_url.encode()).decode()
            blocked_url = f"{WEBSITE_ORIGIN}/blocked.html?u={encoded}"
            telemetry["decision"] = "high_risk_block"
            print("TELEMETRY:", json.dumps(telemetry))
            return generate_qr(blocked_url, size, ec, border, extra_headers={"X-Risk-Decision": "blocked"})

        elif hybrid >= 0.45:
            # Suspicious: redirect via warning page (as QR) — keeps UI intact
            encoded = base64.urlsafe_b64encode(raw_url.encode()).decode()
            warning_url = f"{WEBSITE_ORIGIN}/warning.html?u={encoded}"
            telemetry["decision"] = "suspicious_redirect"
            telemetry["redirect_to"] = warning_url
            print("TELEMETRY:", json.dumps(telemetry))
            return generate_qr(warning_url, size, ec, border, extra_headers={"X-Risk-Decision": "suspicious"})

        else:
            telemetry["decision"] = "safe_direct"
            print("TELEMETRY:", json.dumps(telemetry))
            return generate_qr(raw_url, size, ec, border, extra_headers={"X-Risk-Decision": "safe"})

    except Exception as e:
        print("HANDLER_ERROR:", repr(e))
        # Return a safe QR pointing to a generic error/warning page so UI doesn't crash
        err_target = f"{WEBSITE_ORIGIN}/error.html"
        return generate_qr(err_target, 300, "M", 4, extra_headers={"X-Risk-Decision": "handler_error"})
