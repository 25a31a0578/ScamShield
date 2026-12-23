"""Risk classification, AI JSON validation, and explanation normalization."""

from __future__ import annotations

import json
import re
from typing import Any

HEURISTIC_DISCLAIMER = (
    "Risk scores are heuristic classifications to help guide email safety decisions, "
    "not verified probabilities of fraud."
)

SCREENSHOT_DISCLAIMER = (
    "Important limitation: A screenshot cannot independently verify email headers, "
    "DKIM/SPF authentication, or whether the sender is genuinely who they claim to be. "
    "Treat visible sender addresses and branding as unverified indicators."
)

ALLOWED_SEVERITIES = {"LOW", "MEDIUM", "HIGH"}


def classify_score(score: int) -> str:
    """Map numeric score (0-100) to the three required risk levels."""
    clamped = max(0, min(100, int(score)))
    if clamped <= 29:
        return "SAFE"
    if clamped <= 69:
        return "SUSPICIOUS"
    return "DANGEROUS"


def extract_json_object(raw_text: str) -> dict[str, Any]:
    """Parse JSON from an AI response, stripping optional markdown code fences."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise ValueError("AI service returned an empty response.")

    cleaned = raw_text.strip()
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)```", cleaned, re.IGNORECASE)
    if fence_match:
        cleaned = fence_match.group(1).strip()

    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise ValueError("AI response did not contain a valid JSON object.")
        parsed = json.loads(cleaned[start : end + 1])

    if not isinstance(parsed, dict):
        raise ValueError("AI response JSON must be an object.")
    return parsed


def _normalize_red_flags(raw_flags: Any) -> list[dict[str, str]]:
    if not isinstance(raw_flags, list):
        return []
    normalized: list[dict[str, str]] = []
    for item in raw_flags:
        if isinstance(item, str) and item.strip():
            normalized.append(
                {
                    "title": item.strip()[:120],
                    "description": "Flagged during email security analysis.",
                    "severity": "MEDIUM",
                }
            )
        elif isinstance(item, dict):
            title = str(item.get("title", "")).strip()
            description = str(item.get("description", "")).strip()
            severity = str(item.get("severity", "MEDIUM")).strip().upper()
            if severity not in ALLOWED_SEVERITIES:
                severity = "MEDIUM"
            if title or description:
                normalized.append(
                    {
                        "title": (title or "Suspicious email indicator")[:120],
                        "description": (
                            description or "Flagged as a potentially suspicious email indicator."
                        )[:600],
                        "severity": severity,
                    }
                )
    return normalized[:12]


def normalize_analysis_result(
    raw_data: dict[str, Any],
    *,
    input_type: str,
    url_analysis: dict[str, Any],
    analysis_source: str,
    is_mock: bool = False,
    extracted_email: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Validate and normalize AI output into ScamShield's guaranteed response contract."""
    if not isinstance(raw_data, dict):
        raise ValueError("Analysis payload must be an object.")

    raw_score = raw_data.get("risk_score")
    if isinstance(raw_score, bool) or raw_score is None:
        raise ValueError("AI response is missing a valid numeric risk_score.")
    try:
        risk_score = max(0, min(100, int(round(float(raw_score)))))
    except (TypeError, ValueError) as exc:
        raise ValueError("AI response returned an invalid risk_score.") from exc

    # Ensure risk_level strictly matches the documented score bands.
    risk_level = classify_score(risk_score)

    red_flags = _normalize_red_flags(raw_data.get("red_flags", []))

    # Incorporate confirmed Google Safe Browsing threats into score and red flags.
    sb_flagged = [
        item for item in url_analysis.get("urls", []) if item.get("safe_browsing_status") == "FLAGGED"
    ]
    if sb_flagged:
        for flagged in sb_flagged:
            threats_label = ", ".join(flagged.get("safe_browsing_threats", []) or ["UNSAFE_URL"])
            red_flags.insert(
                0,
                {
                    "title": "URL flagged by Google Safe Browsing",
                    "description": f"The link pointing to domain '{flagged.get('domain')}' matched threat list(s): {threats_label}.",
                    "severity": "HIGH",
                },
            )
        if risk_score < 85:
            risk_score = 85
            risk_level = classify_score(risk_score)

    summary = str(raw_data.get("summary", "")).strip()
    if not summary:
        summary = (
            "No major phishing indicators were identified."
            if risk_level == "SAFE"
            else "Potentially suspicious indicators were detected in this email."
            if risk_level == "SUSPICIOUS"
            else "Multiple high-risk phishing or scam indicators were detected."
        )

    explanation = str(raw_data.get("explanation", "")).strip()
    if not explanation:
        explanation = summary

    recommendation = str(raw_data.get("recommendation", "")).strip()
    if not recommendation:
        if risk_level == "DANGEROUS":
            recommendation = (
                "Do not click any links, download attachments, or share passwords, OTPs, or payment details. "
                "Verify the message directly through the organisation's official website and consider saving a scam report."
            )
        elif risk_level == "SUSPICIOUS":
            recommendation = (
                "Proceed with caution. Verify the sender address independently using official contact details "
                "before replying, clicking links, or making any payments."
            )
        else:
            recommendation = (
                "No obvious scam patterns stood out, but always stay cautious with unexpected links, attachments, "
                "or requests for sensitive information."
            )

    result: dict[str, Any] = {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "summary": summary[:400],
        "red_flags": red_flags,
        "explanation": explanation[:2000],
        "recommendation": recommendation[:1000],
        "input_type": input_type,
        "url_analysis": url_analysis,
        "analysis_source": analysis_source,
        "is_mock": bool(is_mock),
        "heuristic_disclaimer": HEURISTIC_DISCLAIMER,
    }

    if input_type == "image":
        result["screenshot_disclaimer"] = SCREENSHOT_DISCLAIMER
        result["extracted_email"] = extracted_email or {
            "sender_email": "",
            "email_subject": "",
            "email_body": "",
            "visible_urls": [],
        }

    return result
