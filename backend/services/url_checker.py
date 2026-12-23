"""Safe URL extraction, static lexical checks, and Google Safe Browsing lookup.

IMPORTANT: ScamShield never opens, visits, downloads, or resolves suspicious URLs.
"""

from __future__ import annotations

import ipaddress
import os
import re
from typing import Any
from urllib.parse import urlparse

import requests

URL_REGEX = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+",
    re.IGNORECASE,
)

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
}

SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".click",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".zip",
    ".mov",
    ".rest",
    ".cam",
    ".support",
    ".verify",
    ".work",
}

SENSITIVE_KEYWORDS = {
    "login",
    "signin",
    "verify",
    "verification",
    "account",
    "secure",
    "security",
    "update",
    "password",
    "otp",
    "bank",
    "payment",
    "refund",
    "kyc",
    "suspend",
    "unlock",
    "claim",
    "reward",
}

SAFE_BROWSING_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def extract_urls(text: str, max_urls: int = 20) -> list[str]:
    """Extract unique URLs from email text without visiting them."""
    if not text:
        return []
    found: list[str] = []
    seen: set[str] = set()
    for match in URL_REGEX.findall(text):
        cleaned = match.rstrip(".,;:!?'\")>]")
        if not cleaned:
            continue
        normalized = cleaned if cleaned.lower().startswith(("http://", "https://")) else f"http://{cleaned}"
        if normalized not in seen:
            seen.add(normalized)
            found.append(normalized)
        if len(found) >= max_urls:
            break
    return found


def _is_ip_host(hostname: str) -> bool:
    if not hostname:
        return False
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def inspect_url_static(url: str) -> dict[str, Any]:
    """Run local static heuristic checks on a URL string (no network request made)."""
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()
    flags: list[str] = []
    severity_score = 0

    if parsed.scheme.lower() == "http" and any(k in f"{hostname}{path_and_query}" for k in SENSITIVE_KEYWORDS):
        flags.append("Uses unencrypted HTTP with sensitive account or payment keywords.")
        severity_score += 25

    if "@" in parsed.netloc:
        flags.append("Contains '@' in the URL authority, a technique sometimes used to disguise the true destination.")
        severity_score += 35

    if _is_ip_host(hostname):
        flags.append("Uses a raw IP address instead of a recognizable domain name.")
        severity_score += 35

    if "xn--" in hostname:
        flags.append("Uses punycode ('xn--'), which can be used to imitate familiar domain names.")
        severity_score += 30

    if hostname in SHORTENER_DOMAINS:
        flags.append("Uses a URL shortening service that hides the true destination address.")
        severity_score += 25

    if hostname.count(".") >= 4:
        flags.append("Contains an unusually deep chain of subdomains.")
        severity_score += 20

    if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS):
        flags.append("Uses a top-level domain frequently abused in phishing campaigns.")
        severity_score += 20

    if len(url) > 120:
        flags.append("Unusually long URL, which may obscure the real destination.")
        severity_score += 10

    keyword_hits = [k for k in SENSITIVE_KEYWORDS if k in hostname or k in path_and_query]
    if keyword_hits and "-" in hostname:
        flags.append("Hyphenated domain combined with sensitive keywords (possible impersonation).")
        severity_score += 20

    heuristic_level = "LOW"
    if severity_score >= 50:
        heuristic_level = "HIGH"
    elif severity_score >= 20:
        heuristic_level = "MEDIUM"

    return {
        "url": url,
        "domain": hostname or "unknown",
        "scheme": parsed.scheme.lower(),
        "heuristic_risk": heuristic_level,
        "static_flags": flags,
        "safe_browsing_status": "NOT_CONFIGURED",
        "safe_browsing_threats": [],
    }


def check_google_safe_browsing(urls: list[str], timeout_seconds: int = 6) -> dict[str, Any]:
    """Query Google Safe Browsing API v4 if GOOGLE_SAFE_BROWSING_API_KEY is configured."""
    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return {
            "status": "NOT_CONFIGURED",
            "message": "Google Safe Browsing API key is not configured. Only static URL checks were performed.",
            "matches": {},
        }

    if not urls:
        return {
            "status": "NO_URLS",
            "message": "No URLs to check.",
            "matches": {},
        }

    payload = {
        "client": {
            "clientId": "scamshield-email-analyzer",
            "clientVersion": "1.0.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls],
        },
    }

    try:
        response = requests.post(
            SAFE_BROWSING_ENDPOINT,
            params={"key": api_key},
            json=payload,
            timeout=timeout_seconds,
        )
        if response.status_code != 200:
            return {
                "status": "UNAVAILABLE",
                "message": "Google Safe Browsing lookup could not be completed at this time.",
                "matches": {},
            }
        data = response.json()
    except (requests.RequestException, ValueError):
        return {
            "status": "UNAVAILABLE",
            "message": "Google Safe Browsing lookup timed out or encountered a network error.",
            "matches": {},
        }

    matches_by_url: dict[str, list[str]] = {}
    for match in data.get("matches", []) or []:
        threat_url = (match.get("threat") or {}).get("url")
        threat_type = match.get("threatType")
        if threat_url and threat_type:
            matches_by_url.setdefault(threat_url, [])
            if threat_type not in matches_by_url[threat_url]:
                matches_by_url[threat_url].append(threat_type)

    return {
        "status": "FLAGGED" if matches_by_url else "CHECKED_CLEAN",
        "message": (
            f"Google Safe Browsing flagged {len(matches_by_url)} URL(s)."
            if matches_by_url
            else "Google Safe Browsing found no listed threats for these URLs. Note: new phishing links may not yet be listed."
        ),
        "matches": matches_by_url,
    }


def analyze_urls(urls: list[str]) -> dict[str, Any]:
    """Inspect a list of URLs using static heuristics and optional Safe Browsing API."""
    unique_urls: list[str] = []
    seen: set[str] = set()
    for url in urls:
        if url not in seen:
            seen.add(url)
            unique_urls.append(url)

    inspected = [inspect_url_static(u) for u in unique_urls]
    sb_result = check_google_safe_browsing(unique_urls)

    for item in inspected:
        threats = sb_result["matches"].get(item["url"], [])
        if sb_result["status"] in {"CHECKED_CLEAN", "FLAGGED"}:
            item["safe_browsing_status"] = "FLAGGED" if threats else "CHECKED_CLEAN"
            item["safe_browsing_threats"] = threats
            if threats:
                item["heuristic_risk"] = "HIGH"
        else:
            item["safe_browsing_status"] = sb_result["status"]

    return {
        "url_count": len(inspected),
        "safe_browsing_overall_status": sb_result["status"],
        "safe_browsing_message": sb_result["message"],
        "urls": inspected,
        "note": "ScamShield inspects URL text safely and never opens or visits suspicious links.",
    }
