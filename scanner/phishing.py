"""Phishing pattern detection for SMS, WhatsApp, email, and web lure messages."""

from __future__ import annotations

import re
from typing import List, Tuple

PHISHING_RULES: List[Tuple[str, re.Pattern[str], int, str]] = [
    (
        "Fake Account Verification",
        re.compile(
            r"\b(verify\s+(your\s+)?(account|identity|profile|email|upi|kyc|wallet)|account\s+verification\s+required|re-?verify\s+your\s+account|failed\s+verification)\b",
            re.IGNORECASE,
        ),
        18,
        "Asks the user to verify or re-verify an account, a classic phishing pretext.",
    ),
    (
        "Account Suspension Warning",
        re.compile(
            r"\b(account\s+(will\s+be\s+|has\s+been\s+|is\s+)?(suspended|blocked|locked|disabled|terminated|frozen|on\s+hold)|unauthorized\s+(login|activity|access)\s+detected|suspicious\s+sign[\s-]?in)\b",
            re.IGNORECASE,
        ),
        20,
        "Uses threats of account suspension, locking, or unauthorized login alerts to trigger panic.",
    ),
    (
        "Urgent Action Request",
        re.compile(
            r"\b(urgent\s+action|immediate\s+action|respond\s+immediately|verify\s+within|action\s+required\s+immediately|failure\s+to\s+(verify|update|comply))\b",
            re.IGNORECASE,
        ),
        15,
        "Demands immediate action with implied penalties to discourage independent verification.",
    ),
    (
        "Fake Rewards & Lottery",
        re.compile(
            r"\b(congratulations[!,.\s]+you\s+(have\s+)?won|lottery|jackpot|cash\s*prize|claim\s+(your\s+)?(reward|prize|bonus|cashback|gift)|lucky\s+draw|spin\s+and\s+win|unclaimed\s+refund)\b",
            re.IGNORECASE,
        ),
        22,
        "Promises unexpected rewards, prizes, cashback, or lottery winnings to lure clicks or fees.",
    ),
    (
        "Password / OTP Solicitation",
        re.compile(
            r"\b(enter\s+(your\s+)?(password|otp|pin|cvv)|confirm\s+(your\s+)?(otp|password|pin)|reset\s+your\s+password\s+via|login\s+to\s+confirm)\b",
            re.IGNORECASE,
        ),
        24,
        "Solicits passwords, OTPs, PINs, or login confirmation through a message or external link.",
    ),
    (
        "Suspicious Login Link Lure",
        re.compile(
            r"\b(click\s+(the\s+)?(link|below|here)\s+(to\s+)?(login|sign\s*in|verify|unlock|update|claim)|sign\s*in\s+here|log\s*in\s+immediately)\b",
            re.IGNORECASE,
        ),
        16,
        "Directs the user to click a link inside the message to sign in or resolve an urgent issue.",
    ),
    (
        "Bank / Payment Impersonation",
        re.compile(
            r"\b(sbi|state\s+bank|hdfc|icici|axis\s+bank|kotak|pnb|bank\s+of\s+baroda|rbi|reserve\s+bank|paytm|phonepe|gpay|google\s+pay|upi\s+team|netbanking|paypal|visa|mastercard)\b",
            re.IGNORECASE,
        ),
        12,
        "References a bank, payment wallet, or financial institution (frequently impersonated in phishing).",
    ),
    (
        "Fake Delivery / Parcel Notification",
        re.compile(
            r"\b(package|parcel|shipment|courier|consignment|delivery)\b.{0,40}\b(on\s+hold|customs|fee|address\s+incomplete|failed\s+delivery|reschedule|detained|india\s+post|fedex|dhl|bluedart|delhivery)\b",
            re.IGNORECASE,
        ),
        18,
        "Mimics a courier or postal delivery alert requiring fee payment or address confirmation.",
    ),
]


def detect_phishing(text: str, has_urls: bool = False) -> dict:
    """Analyze text for phishing indicators and return score, keywords, and explanations."""
    matched_indicators: List[str] = []
    reasons: List[str] = []
    score = 0

    for label, pattern, weight, reason in PHISHING_RULES:
        if pattern.search(text):
            matched_indicators.append(label)
            reasons.append(reason)
            score += weight

    # Bank impersonation alone in an informational note shouldn't auto-flag high risk,
    # so amplify when paired with urgency, credentials, or an embedded URL.
    if matched_indicators == ["Bank / Payment Impersonation"] and not has_urls:
        score = 8

    if has_urls and any(
        lbl in matched_indicators
        for lbl in (
            "Fake Account Verification",
            "Account Suspension Warning",
            "Password / OTP Solicitation",
            "Bank / Payment Impersonation",
            "Fake Delivery / Parcel Notification",
        )
    ):
        score += 10
        reasons.append("Combines a financial/delivery/verification lure with an embedded link.")

    threats: List[str] = []
    if score >= 14:
        threats.append("Phishing / Social Engineering")
    if "Bank / Payment Impersonation" in matched_indicators and score >= 20:
        threats.append("Financial / Brand Impersonation")

    return {
        "score": min(score, 60),
        "indicators": matched_indicators,
        "reasons": reasons,
        "threats": threats,
    }
