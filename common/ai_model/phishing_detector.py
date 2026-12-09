# -*- coding: utf-8 -*-
"""
Phishing Detector - AI Enhanced
Uses HuggingFace model + heuristics + SSL + WHOIS + Brand detection
"""
import os
import re
import ssl
import socket
import requests
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from urllib.parse import urlparse
from datetime import datetime, timezone
from dotenv import load_dotenv
import tldextract


load_dotenv()

HF_TOKEN = os.getenv("HF_TOKEN")
HF_API_URL = os.getenv(
    "PHISHING_MODEL_URL",
    "https://router.huggingface.co/hf-inference/models/ealvaradob/bert-finetuned-phishing",
)
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

# Known brands for impersonation detection
BRAND_KEYWORDS = [
    "paypal", "google", "microsoft", "apple", "amazon", "facebook",
    "instagram", "netflix", "bank", "twitter", "linkedin", "whatsapp",
    "telegram", "hdfc", "sbi", "icici", "axis", "paytm", "upi"
]

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "account", "banking",
    "confirm", "password", "credential", "suspended", "urgent",
    "click", "free", "winner", "prize", "lucky", "offer"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "short.link", "rebrand.ly", "cutt.ly"
]

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work", "zip", "country"
}

# Canonical brand hostnames used for simple anti-typosquatting checks.
TRUSTED_BRAND_DOMAINS = {
    "google": ["google.com"],
    "github": ["github.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com"],
    "paypal": ["paypal.com"],
    "amazon": ["amazon.com"],
    "apple": ["apple.com", "icloud.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "netflix": ["netflix.com"],
    "linkedin": ["linkedin.com"],
    "telegram": ["telegram.org"],
    "whatsapp": ["whatsapp.com"],
    "hdfcbank": ["hdfcbank.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "onlinesbi": ["onlinesbi.sbi"],
    "icicibank": ["icicibank.com"],
    "axisbank": ["axisbank.com"],
}

BANK_DOMAIN_ALLOWLIST = {
    "hdfcbank.com": {"hdfc", "hdfcbank", "bank"},
    "sbi.co.in": {"sbi", "bank"},
    "onlinesbi.sbi": {"sbi", "bank"},
    "icicibank.com": {"icici", "icicibank", "bank"},
    "axisbank.com": {"axis", "axisbank", "bank"},
}

_DOMAIN_AGE_CACHE = OrderedDict()
_DOMAIN_AGE_CACHE_LOCK = Lock()
_DOMAIN_AGE_CACHE_TTL = 24 * 60 * 60
_DOMAIN_AGE_CACHE_MAX_ENTRIES = 2048


def _levenshtein_distance(a: str, b: str) -> int:
    """Compute edit distance for typosquatting detection."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            insert_cost = curr[j - 1] + 1
            delete_cost = prev[j] + 1
            replace_cost = prev[j - 1] + (0 if ca == cb else 1)
            curr.append(min(insert_cost, delete_cost, replace_cost))
        prev = curr
    return prev[-1]


def _extract_host_and_base(domain: str):
    """Extract hostname, registrable label, and final suffix label."""
    host = (urlparse(f"//{domain}").hostname or domain).lower().rstrip(".")
    labels = [p for p in host.split(".") if p]
    extracted = _TLD_EXTRACT(host)
    base = extracted.domain or (labels[0] if labels else "")
    tld = extracted.suffix.rsplit(".", 1)[-1] if extracted.suffix else ""
    return host, base, tld, labels


def _registrable_domain(host: str) -> str:
    extracted = _TLD_EXTRACT(host)
    return extracted.top_domain_under_public_suffix or host


def detect_typosquatting(domain: str):
    """Detect likely typosquatted brand domains (e.g., githube.com)."""
    host, base, _, _ = _extract_host_and_base(domain)
    findings = []

    for brand, trusted_domains in TRUSTED_BRAND_DOMAINS.items():
        # Legit brand-owned domain suffix should not be penalized.
        if any(host == d or host.endswith(f".{d}") for d in trusted_domains):
            continue

        dist = _levenshtein_distance(base, brand)
        if dist == 1:
            findings.append(f"Possible typosquatting: '{base}' looks like '{brand}'")
            continue

        if base.startswith(brand) and 0 < (len(base) - len(brand)) <= 2:
            findings.append(f"Possible brand mimicry: '{base}' extends '{brand}'")

    return findings


def check_ssl(domain):
    """Check SSL certificate validity"""
    ssl_info = {
        "valid": False,
        "issuer": "Unknown",
        "expires": "Unknown",
        "risk_score": 0,
        "reason": None
    }
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(5)
            s.connect((domain, 443))
            cert = s.getpeercert()
            ssl_info["valid"] = True
            # Get issuer
            issuer = dict(x[0] for x in cert.get("issuer", []))
            ssl_info["issuer"] = issuer.get("organizationName", "Unknown")
            # Get expiry
            expire_str = cert.get("notAfter", "")
            if expire_str:
                expire_date = datetime.strptime(expire_str, "%b %d %H:%M:%S %Y %Z")
                ssl_info["expires"] = expire_date.strftime("%Y-%m-%d")
                days_left = (expire_date - datetime.utcnow()).days
                if days_left < 7:
                    ssl_info["risk_score"] += 30
                    ssl_info["reason"] = f"SSL expires in {days_left} days"
    except ssl.SSLCertVerificationError:
        ssl_info["risk_score"] = 25
        ssl_info["reason"] = "Invalid/Self-signed SSL certificate"
    except Exception:
        ssl_info["risk_score"] = 10
        ssl_info["reason"] = "SSL check failed"
    return ssl_info


def check_domain_age(domain):
    """Domain age via RDAP over HTTPS (WHOIS port 43 is blocked on many networks).
    A failed lookup adds 0 risk: our network problem is not the website's fault."""
    ext = _TLD_EXTRACT(domain)
    if not ext.domain or not ext.suffix:
        return None, 0, None
    reg_domain = f"{ext.domain}.{ext.suffix}"

    now = time.monotonic()
    with _DOMAIN_AGE_CACHE_LOCK:
        cached = _DOMAIN_AGE_CACHE.get(reg_domain)
        if cached:
            expires_at, result = cached
            if expires_at > now:
                _DOMAIN_AGE_CACHE.move_to_end(reg_domain)
                return result
            del _DOMAIN_AGE_CACHE[reg_domain]

    try:
        r = requests.get(f"https://rdap.org/domain/{reg_domain}", timeout=5)
        if r.status_code != 200:
            return None, 0, None
        for ev in r.json().get("events", []):
            if ev.get("eventAction") == "registration":
                created = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                age_days = (datetime.now(timezone.utc) - created).days
                if age_days < 7:
                    result = (age_days, 40, f"Domain only {age_days} days old — very new!")
                elif age_days < 30:
                    result = (age_days, 30, f"Domain only {age_days} days old — recently registered")
                elif age_days < 90:
                    result = (age_days, 20, f"Domain is {age_days} days old — relatively new")
                else:
                    result = (age_days, 0, None)

                with _DOMAIN_AGE_CACHE_LOCK:
                    _DOMAIN_AGE_CACHE[reg_domain] = (
                        time.monotonic() + _DOMAIN_AGE_CACHE_TTL,
                        result,
                    )
                    _DOMAIN_AGE_CACHE.move_to_end(reg_domain)
                    while len(_DOMAIN_AGE_CACHE) > _DOMAIN_AGE_CACHE_MAX_ENTRIES:
                        _DOMAIN_AGE_CACHE.popitem(last=False)
                return result
        return None, 0, None
    except Exception:
        return None, 0, None


def check_brand_impersonation(url, domain):
    """Check if URL impersonates known brands"""
    url_lower = url.lower()
    domain_lower, base_label, _, _ = _extract_host_and_base(domain)
    bank_brands = BANK_DOMAIN_ALLOWLIST.get(_registrable_domain(domain_lower), set())
    detected_brands = []

    for brand in BRAND_KEYWORDS:
        if brand in bank_brands:
            continue
        if brand in url_lower and brand != base_label:
            # Brand mention in URL but primary domain label is different.
            if brand not in base_label:
                detected_brands.append(brand)

        # Brand keyword appears somewhere in host but is not the base label.
        if brand in domain_lower and brand != base_label and brand not in detected_brands:
            detected_brands.append(brand)

    return detected_brands


def ai_classify_url(url):
    from common.ai_model.local_bert import classify_with_local_bert
    return classify_with_local_bert(url)


def _timed_check(label, check, *args):
    started = time.perf_counter()
    try:
        return check(*args)
    finally:
        print(f"[timing] {label}: {time.perf_counter() - started:.2f}s")


def classify_url(url: str):
    """Main classification function"""
    parsed = urlparse(url)
    domain = (parsed.hostname or "").lower()
    if domain.startswith("www."):
        domain = domain[4:]
    host, base_label, tld, labels = _extract_host_and_base(domain)

    score = 0
    reasons = []
    details = {}

    # 1. URL Length
    if len(url) > 75:
        score += 15
        reasons.append("URL is unusually long")

    # 2. IP Address in URL
    if re.search(r'\d+\.\d+\.\d+\.\d+', domain):
        score += 25
        reasons.append("IP address used instead of domain")

    # 3. Suspicious Keywords
    for word in SUSPICIOUS_KEYWORDS:
        if word in url.lower():
            score += 10
            reasons.append(f"Suspicious keyword: '{word}'")

    # 4. URL Shortener
    for short in SHORTENERS:
        if short in domain:
            score += 20
            reasons.append("URL uses a link shortener")

    # 4b. Suspicious TLD and hostname tricks
    if tld in SUSPICIOUS_TLDS:
        score += 20
        reasons.append(f"Suspicious top-level domain '.{tld}'")

    if "xn--" in host:
        score += 20
        reasons.append("Punycode domain detected (possible homograph attack)")

    # Too many subdomains are often used to look legitimate at a glance.
    if len(labels) >= 4:
        score += 10
        reasons.append("Domain has many subdomains")

    # These checks are independent, so run them concurrently.
    with ThreadPoolExecutor(max_workers=3) as executor:
        ssl_future = executor.submit(_timed_check, "SSL", check_ssl, domain)
        age_future = executor.submit(_timed_check, "RDAP", check_domain_age, domain)
        ai_future = executor.submit(_timed_check, "AI", ai_classify_url, url)

        ssl_info = ssl_future.result()
        age_days, whois_score, whois_reason = age_future.result()
        ai_label, ai_confidence = ai_future.result()

    # 5. SSL Check
    details["ssl"] = ssl_info
    if ssl_info["risk_score"] > 0:
        score += ssl_info["risk_score"]
        if ssl_info["reason"]:
            reasons.append(f"SSL: {ssl_info['reason']}")

    # 6. Domain registration age
    details["domain_age"] = age_days
    score += whois_score
    if whois_reason:
        reasons.append(whois_reason)

    # 7. Brand Impersonation
    brands = check_brand_impersonation(url, domain)
    details["impersonated_brands"] = brands
    if brands:
        score += 30
        reasons.append(f"Brand impersonation detected: {', '.join(brands)}")

    # 7b. Typosquatting detection
    typo_findings = detect_typosquatting(domain)
    details["typosquatting_findings"] = typo_findings
    if typo_findings:
        score += 60
        reasons.extend(typo_findings)

    # 8. AI Model Classification
    details["ai_label"] = ai_label
    details["ai_confidence"] = ai_confidence

    if ai_label == "PHISHING":
        ai_conf = float(ai_confidence or 0.0)
        ai_add = int(max(15, min(45, ai_conf * 0.45)))
        score += ai_add
        reasons.append(
            f"AI model flagged as phishing ({ai_confidence}% confidence, +{ai_add} risk)"
        )
    elif ai_label == "SAFE":
        ai_conf = float(ai_confidence or 0.0)
        ai_reduce = int(max(3, min(12, ai_conf * 0.12)))
        score = max(0, score - ai_reduce)

    # 9. Zero-shot AI Model Classification
    llm_result = {"label": None, "confidence": None, "error": None}
    llm_label = llm_result.get("label")
    llm_confidence = llm_result.get("confidence")
    llm_error = llm_result.get("error")
    llm_strength = llm_result.get("ensemble_strength")
    llm_votes = llm_result.get("model_votes") or []

    details["llm_label"] = llm_label
    details["llm_confidence"] = llm_confidence
    details["llm_error"] = llm_error
    details["llm_strength"] = llm_strength
    details["llm_votes"] = llm_votes

    if llm_label == "PHISHING":
        llm_conf = float(llm_confidence or 0.0)
        llm_add = int(max(10, min(35, llm_conf * 0.35)))
        if isinstance(llm_strength, (int, float)) and llm_strength >= 40:
            llm_add += 5
        score += llm_add
        reasons.append(
            f"Zero-shot AI flagged phishing ({llm_confidence}% confidence, +{llm_add} risk)"
        )
    elif llm_label == "SAFE":
        llm_conf = float(llm_confidence or 0.0)
        llm_reduce = int(max(2, min(8, llm_conf * 0.08)))
        score = max(0, score - llm_reduce)
    elif llm_error:
        reasons.append(f"Zero-shot AI model unavailable: {llm_error}")

    if ai_label and llm_label and ai_label != llm_label:
        reasons.append("AI models disagree, applying cautious scoring")
        score += 5

    # Final Verdict
    score = min(score, 100)
    if score >= 70:
        verdict = "PHISHING"
    elif score >= 40:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    return {
        "verdict": verdict,
        "risk_score": score,
        "reasons": reasons,
        "ssl_info": ssl_info,
        "domain_age": age_days,
        "impersonated_brands": brands,
        "ai_label": ai_label,
        "ai_confidence": ai_confidence,
        "llm_label": llm_label,
        "llm_confidence": llm_confidence,
        "llm_error": llm_error,
    }