"""Digital Arrest Scam detection rules and scoring."""

from __future__ import annotations

import re
from typing import List, Tuple

DIGITAL_ARREST_RULES: List[Tuple[str, re.Pattern[str], int, str]] = [
    (
        "Digital Arrest Threat",
        re.compile(
            r"\b(digital\s+arrest|under\s+digital\s+arrest|you\s+are\s+under\s+arrest|placed\s+under\s+arrest|arrest\s+warrant|non-?bailable\s+warrant)\b",
            re.IGNORECASE,
        ),
        35,
        "Explicitly mentions 'digital arrest' or an arrest warrant—Indian law enforcement never conducts arrests over phone or video calls.",
    ),
    (
        "Law Enforcement / Agency Impersonation",
        re.compile(
            r"\b(cbi\s+investigation|central\s+bureau\s+of\s+investigation|enforcement\s+directorate|\bed\s+(?:officer|notice|case|investigation)\b|mumbai\s+police|delhi\s+police|cyber\s+(?:cell|crime\s+branch)|ncb|narcotics\s+control|trai\s+disconnect|police\s+verification|crime\s+branch)\b",
            re.IGNORECASE,
        ),
        24,
        "Claims to represent CBI, ED, Police, NCB, or TRAI to intimidate the target with official authority.",
    ),
    (
        "Video Call Interrogation / Screen Sharing",
        re.compile(
            r"\b(video\s+call\s+interrogation|join\s+(a\s+)?(skype|whatsapp\s+video|zoom)\s+call|stay\s+on\s+(the\s+)?(video\s+)?call|do\s+not\s+disconnect|share\s+your\s+screen|screen\s+sharing|keep\s+camera\s+on)\b",
            re.IGNORECASE,
        ),
        28,
        "Pressures the victim into video-call interrogation or screen sharing, a hallmark of digital arrest scams.",
    ),
    (
        "Money Transfer to Avoid Arrest",
        re.compile(
            r"\b(pay\s+immediately\s+to\s+avoid\s+arrest|money\s+transfer\s+for\s+verification|transfer\s+(funds|money|amount)\s+(for|to)\s+(verification|clearance|rbi|court|bail)|avoid\s+arrest|settle\s+the\s+case|legal\s+clearance\s+fee)\b",
            re.IGNORECASE,
        ),
        34,
        "Demands money transfer for 'verification', 'clearance', or to avoid arrest—genuine authorities never demand payment to stop an arrest.",
    ),
    (
        "Fake Seized Parcel / Money Laundering Allegation",
        re.compile(
            r"\b(parcel\s+(with|containing)\s+(drugs|mdma|passports|contraband)|aadhaar\s+(is\s+)?linked\s+to\s+(crime|money\s+laundering|illegal)|money\s+laundering\s+case|bank\s+account\s+linked\s+to\s+fraud|sim\s+card\s+will\s+be\s+blocked\s+in\s+\d+\s+hours?)\b",
            re.IGNORECASE,
        ),
        24,
        "Uses fabricated courier/contraband or Aadhaar money-laundering accusations to manufacture panic.",
    ),
]


def detect_digital_arrest(text: str) -> dict:
    """Detect digital arrest scam indicators, keywords, and psychological coercion cues."""
    matched_patterns: List[str] = []
    reasons: List[str] = []
    score = 0

    for label, pattern, weight, reason in DIGITAL_ARREST_RULES:
        if pattern.search(text):
            matched_patterns.append(label)
            reasons.append(reason)
            score += weight

    # Multiple digital arrest indicators together strongly confirm an extortion/impersonation attempt
    if len(matched_patterns) >= 2:
        score += 15

    threats: List[str] = []
    if matched_patterns:
        threats.append("Digital Arrest Scam")
        if any("Impersonation" in m for m in matched_patterns):
            threats.append("Authority Impersonation")

    return {
        "score": min(score, 85),
        "keywords": matched_patterns,
        "reasons": reasons,
        "threats": threats,
    }
