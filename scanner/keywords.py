"""Curated high-risk keyword and pattern definitions for CyberShield AI."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List


@dataclass(frozen=True)
class KeywordRule:
    """Represents a weighted keyword or regex detection rule."""

    label: str
    pattern: re.Pattern[str]
    weight: int
    category: str
    reason: str


def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


HIGH_RISK_KEYWORD_RULES: List[KeywordRule] = [
    KeywordRule(
        label="Share OTP",
        pattern=_compile(r"\b(share|send|enter|provide|forward|confirm)\b.{0,24}\b(otp|one[\s-]?time[\s-]?password)\b|\bshare\s+otp\b"),
        weight=26,
        category="Credential Harvesting",
        reason="Requests an OTP (One-Time Password), which legitimate banks and agencies never ask you to share.",
    ),
    KeywordRule(
        label="Share Password / PIN / CVV",
        pattern=_compile(r"\b(share|send|enter|verify|confirm|update)\b.{0,24}\b(password|pin|mpin|atm\s*pin|cvv|passcode)\b|\bshare\s+password\b"),
        weight=26,
        category="Credential Harvesting",
        reason="Solicits sensitive authentication credentials such as passwords, PINs, or CVV numbers.",
    ),
    KeywordRule(
        label="Bank Account Blocked / Suspended",
        pattern=_compile(r"\b(bank\s+account|account|debit\s+card|credit\s+card|netbanking|upi)\b.{0,28}\b(blocked|suspended|deactivated|frozen|restricted|closed|terminated)\b|\baccount\s+suspended\b|\bbank\s+account\s+blocked\b"),
        weight=20,
        category="Phishing",
        reason="Uses account suspension or blocking fear tactics commonly seen in banking phishing scams.",
    ),
    KeywordRule(
        label="Urgent Payment",
        pattern=_compile(r"\b(urgent\s+payment|pay\s+immediately|immediate\s+payment|transfer\s+immediately|clear\s+dues\s+immediately|penalty\s+if\s+not\s+paid)\b"),
        weight=20,
        category="Financial Coercion",
        reason="Pressures the recipient into making an immediate payment without time to verify.",
    ),
    KeywordRule(
        label="KYC Update",
        pattern=_compile(r"\b(kyc\s+update|update\s+(your\s+)?kyc|complete\s+(your\s+)?kyc|re-?kyc|pan\s+update|aadhaar\s+kyc)\b"),
        weight=18,
        category="Phishing",
        reason="References urgent KYC or identity verification, a leading pretext in Indian banking SMS/WhatsApp scams.",
    ),
    KeywordRule(
        label="Click Immediately / Urgent CTA",
        pattern=_compile(r"\b(click\s+immediately|click\s+here\s+now|tap\s+the\s+link\s+immediately|act\s+now|within\s+\d+\s*(hours?|hrs?|minutes?|mins?)|expires?\s+today|last\s+warning|final\s+notice)\b"),
        weight=14,
        category="Urgency Manipulation",
        reason="Creates artificial time pressure ('click immediately', 'within 24 hours', 'final notice') to bypass careful checking.",
    ),
    KeywordRule(
        label="Confidential Information Request",
        pattern=_compile(r"\b(confidential\s+information|sensitive\s+details|personal\s+details|bank\s+details|card\s+details|keep\s+this\s+confidential|do\s+not\s+tell\s+anyone)\b"),
        weight=16,
        category="Social Engineering",
        reason="Requests confidential personal/financial information or demands secrecy from family and friends.",
    ),
]


def detect_high_risk_keywords(text: str) -> dict:
    """Scan text against high-risk keyword rules and return structured findings."""
    matched_keywords: List[str] = []
    reasons: List[str] = []
    categories: List[str] = []
    score = 0

    for rule in HIGH_RISK_KEYWORD_RULES:
        if rule.pattern.search(text):
            matched_keywords.append(rule.label)
            reasons.append(rule.reason)
            if rule.category not in categories:
                categories.append(rule.category)
            score += rule.weight

    return {
        "score": min(score, 45),
        "keywords": matched_keywords,
        "reasons": reasons,
        "threats": categories,
    }
