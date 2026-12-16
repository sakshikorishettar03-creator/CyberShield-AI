"""Deceptive URL extraction and static heuristic analysis."""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, List, Tuple
from urllib.parse import urlparse

URL_REGEX = re.compile(
    r"""(?ix)
    \b(
        (?:https?://|hxxps?://)[^\s<>'"{}|\\^`\[\]]+
        |
        (?:www\.)[a-z0-9\-._~%]+(?:\.[a-z]{2,})(?:/[^\s<>'"{}|\\^`\[\]]*)?
        |
        (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+
        (?:com|in|org|net|co|io|xyz|top|click|tk|ml|ga|cf|gq|info|biz|vip|icu|buzz|loan|win|online|site|website|live|support|club|link|me|ly|gl|gd)
        (?::\d{2,5})?
        (?:/[^\s<>'"{}|\\^`\[\]]*)?
    )
    """
)

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "rb.gy",
    "is.gd",
    "cutt.ly",
    "ow.ly",
    "tiny.cc",
    "shorturl.at",
    "short.io",
    "rebrand.ly",
    "t.ly",
    "v.gd",
    "bl.ink",
    "clck.ru",
    "shrtco.de",
}

RISKY_TLDS = {
    "xyz",
    "top",
    "click",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "buzz",
    "loan",
    "win",
    "icu",
    "vip",
    "support",
    "work",
    "rest",
    "cam",
    "cfd",
    "sbs",
    "quest",
}

SUSPICIOUS_EXTENSIONS = (
    ".apk",
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".vbs",
    ".js",
    ".ps1",
    ".msi",
    ".jar",
    ".zip",
    ".rar",
)

TRUSTED_BRAND_DOMAINS: Dict[str, List[str]] = {
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "axis": ["axisbank.com"],
    "kotak": ["kotak.com"],
    "rbi": ["rbi.org.in"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "google": ["google.com", "google.co.in"],
    "paypal": ["paypal.com"],
    "amazon": ["amazon.in", "amazon.com"],
    "flipkart": ["flipkart.com"],
    "microsoft": ["microsoft.com", "live.com"],
    "apple": ["apple.com", "icloud.com"],
    "whatsapp": ["whatsapp.com"],
    "cybercrime": ["cybercrime.gov.in"],
    "indiapost": ["indiapost.gov.in"],
    "fedex": ["fedex.com"],
    "dhl": ["dhl.com"],
    "uidai": ["uidai.gov.in"],
    "incometax": ["incometax.gov.in"],
}

DECEPTIVE_PATH_TOKENS = (
    "login",
    "verify",
    "kyc",
    "update",
    "secure",
    "signin",
    "account",
    "suspend",
    "unlock",
    "confirm",
    "reward",
    "claim",
    "otp",
    "banking",
    "wallet",
    "warrant",
    "police",
)


def _normalize_homoglyphs(label: str) -> str:
    """Normalize common leetspeak/homoglyph substitutions for brand typo checks."""
    replacements = {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
    normalized = "".join(replacements.get(ch, ch) for ch in label.lower())
    normalized = normalized.replace("rn", "m").replace("vv", "w")
    return normalized


def _levenshtein(a: str, b: str) -> int:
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
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def extract_urls(text: str) -> List[str]:
    """Extract unique URLs from text while cleaning trailing punctuation."""
    seen = set()
    urls: List[str] = []
    for match in URL_REGEX.finditer(text):
        raw = match.group(0).rstrip(".,);:!?\"'")
        if raw.lower().startswith("hxxp"):
            raw = "http" + raw[4:]
        if raw and raw not in seen:
            seen.add(raw)
            urls.append(raw)
    return urls


def _is_ip_host(host: str) -> bool:
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        pass
    # Catch obfuscated hex/decimal IP forms like 0x7f.0.0.1 or single integer IP
    if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){3}", cleaned, re.IGNORECASE):
        return True
    if re.fullmatch(r"\d{8,12}", cleaned):
        return True
    return False


def _detect_brand_spoof(host: str) -> Tuple[str | None, str | None]:
    """Detect brand impersonation or typosquatting in domain labels."""
    host_l = host.lower().split(":")[0]
    labels = [lbl for lbl in host_l.split(".") if lbl]
    if len(labels) < 2:
        return None, None

    registrable = ".".join(labels[-2:])
    # Handle .co.in / .gov.in style two-part public suffixes
    if len(labels) >= 3 and labels[-1] in {"in", "uk", "au"} and labels[-2] in {"co", "gov", "org", "nic", "ac"}:
        registrable = ".".join(labels[-3:])

    for brand, official_domains in TRUSTED_BRAND_DOMAINS.items():
        if registrable in official_domains:
            return None, None

        # Check if brand appears as subdomain or hyphenated impersonation (e.g. sbi-kyc-update.top)
        if any(brand in lbl for lbl in labels):
            return (
                f"Impersonates '{brand}' brand on unofficial domain '{registrable}'",
                brand,
            )

        # Check typosquatting / homoglyphs against each domain label
        for lbl in labels[:-1]:
            cleaned_lbl = re.sub(r"[^a-z0-9]", "", lbl)
            norm_lbl = _normalize_homoglyphs(cleaned_lbl)
            if len(cleaned_lbl) >= 4:
                if brand in norm_lbl and brand not in cleaned_lbl:
                    return (
                        f"Uses lookalike/homoglyph characters ('{lbl}') imitating '{brand}'",
                        brand,
                    )
                if len(brand) >= 4 and _levenshtein(norm_lbl, brand) == 1:
                    return (
                        f"Possible misspelled brand domain ('{lbl}') closely resembling '{brand}'",
                        brand,
                    )
    return None, None


def analyze_url(raw_url: str) -> dict:
    """Perform static security inspection of a single URL without fetching it."""
    normalized_for_parse = raw_url if "://" in raw_url else f"http://{raw_url}"
    has_explicit_scheme = "://" in raw_url
    parsed = urlparse(normalized_for_parse)
    scheme = parsed.scheme.lower() if has_explicit_scheme else "unspecified"
    netloc = parsed.netloc
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()

    flags: List[str] = []
    reasons: List[str] = []
    score = 0

    # 1. @ symbol in URL (userinfo trick: https://bank.com@evil.com)
    if "@" in netloc or "@" in raw_url.split("/")[2:3]:
        flags.append("@ Symbol Trick")
        reasons.append("Contains '@' in the URL authority, which browsers treat as username@host to disguise the real destination.")
        score += 32

    # 2. Punycode or non-ASCII characters (IDN homograph attack)
    if "xn--" in host or any(ord(ch) > 127 for ch in raw_url):
        flags.append("Punycode / Lookalike Characters")
        reasons.append("Contains Punycode ('xn--') or non-ASCII characters often used in homograph lookalike domains.")
        score += 30

    # 3. IP-address-based URL
    if host and _is_ip_host(host):
        flags.append("IP-Address URL")
        reasons.append(f"Uses a raw IP address ('{host}') instead of a verified domain name.")
        score += 30

    # 4. URL Shortener
    if host in URL_SHORTENERS or any(host.endswith("." + s) for s in URL_SHORTENERS):
        flags.append("URL Shortener")
        reasons.append(f"Uses URL shortener '{host}', hiding the true destination website.")
        score += 18

    # 5. Risky TLD
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in RISKY_TLDS:
        flags.append(f"High-Risk TLD (.{tld})")
        reasons.append(f"Uses '.{tld}', a top-level domain frequently abused in disposable phishing campaigns.")
        score += 18

    # 6. Misspelled / impersonated brand
    brand_msg, _ = _detect_brand_spoof(host)
    if brand_msg:
        flags.append("Brand Impersonation / Lookalike")
        reasons.append(brand_msg + ".")
        score += 32

    # 7. Unusual subdomains or excessive hyphens
    labels = [lbl for lbl in host.split(".") if lbl]
    if len(labels) >= 4 and not _is_ip_host(host):
        flags.append("Unusual Subdomain Depth")
        reasons.append(f"Has {len(labels)} domain levels ('{host}'), a pattern used to bury the real domain behind trusted-looking subdomains.")
        score += 14

    if host.count("-") >= 2:
        flags.append("Multiple Hyphens in Domain")
        reasons.append("Domain contains multiple hyphens, commonly seen in auto-generated phishing domains.")
        score += 12

    # 8. Suspicious URL file extension
    clean_path = (parsed.path or "").lower()
    if any(clean_path.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
        flags.append("Executable / High-Risk File Link")
        reasons.append("URL points directly to an installable or executable file (such as .apk, .exe, or .zip).")
        score += 30

    # 9. Suspicious characters or deceptive path keywords
    if re.search(r"%[0-9a-f]{2}", raw_url, re.IGNORECASE) and ("http" in parsed.query.lower() or "redirect" in parsed.query.lower() or "url=" in parsed.query.lower()):
        flags.append("Encoded Redirect Parameters")
        reasons.append("Contains URL-encoded redirect parameters that can bounce users to a hidden malicious site.")
        score += 16

    matched_path_tokens = [tok for tok in DECEPTIVE_PATH_TOKENS if tok in path_and_query]
    if matched_path_tokens and (score > 0 or len(matched_path_tokens) >= 2):
        flags.append("Sensitive Action Path")
        reasons.append(f"URL path/query references sensitive terms ({', '.join(matched_path_tokens[:3])}).")
        score += 10

    # 10. HTTP instead of HTTPS (or HTTPS caveat)
    https_note = ""
    if scheme == "http":
        flags.append("Insecure HTTP (No Encryption)")
        reasons.append("Uses unencrypted HTTP instead of HTTPS, exposing submitted credentials or data to interception.")
        score += 12
    elif scheme == "https":
        https_note = "Note: Uses HTTPS encryption, but HTTPS alone never guarantees a site is legitimate—phishing sites also use HTTPS."

    return {
        "url": raw_url,
        "host": host or raw_url,
        "scheme": scheme,
        "flags": flags,
        "reasons": reasons,
        "https_note": https_note,
        "risk_points": min(score, 65),
        "is_suspicious": len(flags) > 0,
    }


def analyze_urls_in_text(text: str) -> dict:
    """Extract and analyze all URLs inside text."""
    urls = extract_urls(text)
    inspected = [analyze_url(u) for u in urls]

    all_flags: List[str] = []
    all_reasons: List[str] = []
    max_url_score = 0
    suspicious_urls: List[dict] = []

    for item in inspected:
        max_url_score = max(max_url_score, item["risk_points"])
        for flag in item["flags"]:
            if flag not in all_flags:
                all_flags.append(flag)
        for reason in item["reasons"]:
            if reason not in all_reasons:
                all_reasons.append(reason)
        if item["is_suspicious"] or item["https_note"]:
            suspicious_urls.append(item)

    threats = ["Deceptive / Suspicious URL"] if any(i["is_suspicious"] for i in inspected) else []

    return {
        "urls": inspected,
        "suspicious_urls": suspicious_urls,
        "url_count": len(inspected),
        "score": max_url_score,
        "flags": all_flags,
        "reasons": all_reasons,
        "threats": threats,
    }
