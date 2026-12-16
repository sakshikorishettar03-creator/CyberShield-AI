"""Unified message, URL, and threat scoring engine for CyberShield AI."""

from __future__ import annotations

import re
from typing import List

from scanner.digital_arrest import detect_digital_arrest
from scanner.keywords import detect_high_risk_keywords
from scanner.phishing import detect_phishing
from scanner.url_analyzer import analyze_urls_in_text

NO_MATCH_MESSAGE = (
    "No matching warning signs detected. However, this does not guarantee that the message or link is safe."
)


def classify_risk_level(score: int) -> str:
    """Classify integer score 0-100 into LOW RISK, MEDIUM RISK, or HIGH RISK."""
    if score >= 60:
        return "HIGH RISK"
    if score >= 25:
        return "MEDIUM RISK"
    return "LOW RISK"


def mask_sensitive_content(text: str, max_length: int = 120) -> str:
    """Mask potential PII (emails, phone/card/account numbers, OTP digits) for scan history."""
    masked = re.sub(
        r"\b([A-Za-z0-9._%+-]{1,2})[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b",
        r"\1***@\2",
        text,
    )
    # Mask sequences of 6+ digits (phone numbers, card numbers, account numbers)
    masked = re.sub(
        r"\b(\d{2})\d{3,12}(\d{2})\b",
        lambda m: f"{m.group(1)}{'*' * max(3, len(m.group(0)) - 4)}{m.group(2)}",
        masked,
    )
    # Mask 4-6 digit codes immediately adjacent to OTP/PIN/CVV words
    masked = re.sub(
        r"(?i)(\b(?:otp|pin|cvv|code)\b\s*(?:is|:|-)?\s*)(\d{4,6})\b",
        r"\1****",
        masked,
    )
    collapsed = " ".join(masked.split())
    if len(collapsed) > max_length:
        return collapsed[: max_length - 3] + "..."
    return collapsed


def _build_recommendations(
    risk_level: str,
    threats: List[str],
    has_suspicious_urls: bool,
    has_digital_arrest: bool,
    has_apk_link: bool,
) -> List[str]:
    """Generate targeted safety recommendations based on detected threat categories."""
    actions: List[str] = []

    if has_digital_arrest:
        actions.extend([
            "Disconnect any active call or video call immediately—police, CBI, ED, and courts never conduct 'digital arrests' or interrogations on video calls.",
            "Do NOT transfer money for 'verification' or 'legal clearance' and never share your screen.",
            "Call India's official Cyber Crime Helpline 1930 (24/7) or report at https://cybercrime.gov.in if threatened or financially defrauded.",
        ])

    if has_apk_link:
        actions.append("Do NOT download or install APK/executable files from SMS, WhatsApp, or browser links; install apps only from Google Play Store or official app stores.")

    if has_suspicious_urls:
        actions.append("Do NOT click the link or enter credentials on the destination page. Manually type the official website address or use your bank's verified app.")

    if any("Credential" in t or "Phishing" in t or "Impersonation" in t for t in threats):
        actions.append("Never share OTPs, passwords, PINs, or CVV numbers with anyone claiming to be support, bank staff, or government officers.")

    if risk_level == "HIGH RISK":
        actions.append("If you already clicked a link or shared credentials, immediately freeze your bank card/UPI, change passwords, and call 1930.")
    elif risk_level == "MEDIUM RISK":
        actions.append("Verify this message independently using the organization's official phone number or verified website before taking any action.")
    else:
        actions.append("Always stay cautious: verify unknown senders independently, check domain spelling carefully, and never share sensitive codes.")

    # Deduplicate while preserving order
    unique_actions: List[str] = []
    for act in actions:
        if act not in unique_actions:
            unique_actions.append(act)
    return unique_actions


def analyze_message(content: str, scan_type: str = "auto") -> dict:
    """Run all heuristic detection modules and return a comprehensive risk report."""
    cleaned = content.strip()
    url_res = analyze_urls_in_text(cleaned)
    has_urls = url_res["url_count"] > 0

    phish_res = detect_phishing(cleaned, has_urls=has_urls)
    arrest_res = detect_digital_arrest(cleaned)
    kw_res = detect_high_risk_keywords(cleaned)

    # Combine weighted scores across modules without exceeding 100
    raw_score = (
        phish_res["score"] * 0.85
        + url_res["score"] * 0.90
        + arrest_res["score"] * 0.95
        + kw_res["score"] * 0.75
    )

    # Multi-vector synergy bonus (e.g., phishing + deceptive URL + high-risk keyword)
    active_vectors = sum([
        phish_res["score"] >= 14,
        url_res["score"] >= 18,
        arrest_res["score"] >= 20,
        kw_res["score"] >= 16,
    ])
    if active_vectors >= 3:
        raw_score += 12
    elif active_vectors == 2:
        raw_score += 6

    risk_score = max(0, min(100, int(round(raw_score))))
    risk_level = classify_risk_level(risk_score)

    # Aggregate threats, keywords, reasons
    detected_threats: List[str] = []
    for bucket in (arrest_res["threats"], phish_res["threats"], url_res["threats"], kw_res["threats"]):
        for t in bucket:
            if t not in detected_threats:
                detected_threats.append(t)

    suspicious_keywords: List[str] = []
    for bucket in (arrest_res["keywords"], kw_res["keywords"], phish_res["indicators"]):
        for kw in bucket:
            if kw not in suspicious_keywords:
                suspicious_keywords.append(kw)

    reasons: List[str] = []
    for bucket in (arrest_res["reasons"], phish_res["reasons"], kw_res["reasons"], url_res["reasons"]):
        for r in bucket:
            if r not in reasons:
                reasons.append(r)

    # Include HTTPS caveat if an HTTPS URL was present with no other red flags
    https_notes = [u["https_note"] for u in url_res["urls"] if u.get("https_note")]
    if not reasons and https_notes:
        reasons.append(https_notes[0])

    no_patterns_found = (
        len(detected_threats) == 0
        and len(suspicious_keywords) == 0
        and not any(u["is_suspicious"] for u in url_res["urls"])
    )

    if no_patterns_found:
        summary_notice = NO_MATCH_MESSAGE
        if NO_MATCH_MESSAGE not in reasons:
            reasons.insert(0, NO_MATCH_MESSAGE)
    else:
        summary_notice = (
            f"Detected {len(detected_threats)} threat category(s) and {len(reasons)} risk indicator(s). "
            "Treat this content with extreme caution."
            if risk_level == "HIGH RISK"
            else f"Detected {len(reasons)} potential warning sign(s). Verify independently before trusting."
        )

    has_apk_link = any("Executable / High-Risk File Link" in u["flags"] for u in url_res["urls"])
    recommended_actions = _build_recommendations(
        risk_level=risk_level,
        threats=detected_threats,
        has_suspicious_urls=any(u["is_suspicious"] for u in url_res["urls"]),
        has_digital_arrest=bool(arrest_res["threats"]),
        has_apk_link=has_apk_link,
    )

    inferred_type = "url" if (scan_type == "url" or (url_res["url_count"] >= 1 and len(cleaned.split()) <= 2)) else "message"

    return {
        "scan_type": inferred_type,
        "risk_score": risk_score,
        "risk_percentage": f"{risk_score}%",
        "risk_level": risk_level,
        "summary_notice": summary_notice,
        "no_patterns_found": no_patterns_found,
        "detected_threats": detected_threats,
        "suspicious_keywords": suspicious_keywords,
        "suspicious_urls": url_res["suspicious_urls"],
        "extracted_url_count": url_res["url_count"],
        "reasons": reasons,
        "recommended_actions": recommended_actions,
        "breakdown": {
            "phishing_score": phish_res["score"],
            "url_score": url_res["score"],
            "digital_arrest_score": arrest_res["score"],
            "keyword_score": kw_res["score"],
        },
        "disclaimer": (
            "Heuristic & pattern-based static analysis only. Absence of matching keywords never guarantees "
            "that a message, caller, or website is safe."
        ),
    }
