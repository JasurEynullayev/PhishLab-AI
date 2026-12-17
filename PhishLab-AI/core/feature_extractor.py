"""URL feature extraction shared by the rule engine, the ML model and train_model.py.

Nothing here performs network access: URLs are only parsed as strings.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "account", "update", "secure",
    "banking", "confirm", "password", "passwd", "wallet", "invoice", "payment", "unlock",
    "suspend", "limited", "webscr", "authenticate", "recover", "security", "credential",
    "billing", "support",
)
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work", "country",
    "kim", "loan", "men", "stream", "download", "gdn", "icu", "cyou", "buzz", "rest", "link",
}
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "lnkd.in",
}
TWO_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "com.tr", "co.jp", "com.br", "co.in",
    "com.cn", "com.az", "org.az", "edu.az", "gov.az",
}
BRAND_KEYWORDS = (
    "paypal", "microsoft", "apple", "google", "amazon", "facebook", "instagram", "netflix",
    "dhl", "fedex", "binance", "coinbase", "metamask", "linkedin", "whatsapp", "telegram",
    "outlook", "office365", "dropbox", "docusign", "kapitalbank", "pashabank", "unibank", "azercell",
)
LEGIT_BRAND_DOMAINS = {
    "googleapis.com", "gstatic.com", "googleusercontent.com", "googlevideo.com",
    "microsoftonline.com", "amazonaws.com", "fbcdn.net",
}
EXECUTABLE_EXTENSIONS = (".exe", ".scr", ".bat", ".cmd", ".msi", ".vbs", ".jar", ".apk", ".hta", ".lnk", ".iso")

FEATURE_NAMES = [
    "url_length", "domain_length", "num_subdomains", "num_dots", "num_hyphens",
    "has_ip_address", "is_https", "has_at_symbol", "num_suspicious_keywords", "has_punycode",
    "num_digits", "query_length", "path_length", "char_entropy", "domain_digit_ratio",
    "suspicious_tld", "is_url_shortener", "num_query_params", "has_nonstandard_port",
    "path_depth", "num_percent_encodings",
]


def parse_url(url: str) -> dict:
    """Parse a URL string (with or without scheme) into its parts."""
    raw = url.strip()
    has_scheme = "://" in raw
    empty = {"scheme": "", "host": "", "path": "", "query": "", "port": None, "has_userinfo": False}
    try:
        u = urlparse(raw if has_scheme else "//" + raw)
        host = (u.hostname or "").lower().rstrip(".")
        try:
            port = u.port
        except ValueError:
            port = None
        return {"scheme": (u.scheme or "").lower() if has_scheme else "", "host": host,
                "path": u.path or "", "query": u.query or "", "port": port,
                "has_userinfo": "@" in (u.netloc or "")}
    except ValueError:
        return empty


def is_ip_host(host: str) -> bool:
    if not host:
        return False
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return bool(re.fullmatch(r"0x[0-9a-f]+|\d{8,10}", h))


def split_host(host: str) -> tuple[int, str, str]:
    """Return (number_of_subdomains, registered_domain, tld). Heuristic, no public-suffix list."""
    if not host or is_ip_host(host):
        return 0, host, ""
    labels = host.split(".")
    if len(labels) < 2:
        return 0, host, ""
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES:
        return len(labels) - 3, ".".join(labels[-3:]), labels[-1]
    return len(labels) - 2, ".".join(labels[-2:]), labels[-1]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in Counter(text).values())


def matched_keywords(url: str) -> list[str]:
    low = url.lower()
    return [k for k in SUSPICIOUS_KEYWORDS if k in low]


def brand_impersonation(host: str) -> str | None:
    """Brand name appearing in the host although the registered domain is not the brand's."""
    _, reg, _ = split_host(host)
    if reg in LEGIT_BRAND_DOMAINS:
        return None
    first = reg.split(".")[0] if reg else ""
    for b in BRAND_KEYWORDS:
        if b in host and first != b:
            return b
    return None


def _deleet(label: str) -> str:
    return (label.replace("0", "o").replace("1", "l").replace("3", "e")
            .replace("5", "s").replace("rn", "m").replace("vv", "w"))


def lookalike_brand(host: str) -> str | None:
    """Detect look-alike labels such as 'paypa1' or 'rnicrosoft' (character substitution) in any host label."""
    if not host or is_ip_host(host):
        return None
    labels = host.split(".")[:-1]
    for label in labels:
        for b in BRAND_KEYWORDS:
            if b not in label and b in _deleet(label):
                return b
    return None


def extract_url_features(url: str) -> dict[str, float]:
    raw = url.strip()
    p = parse_url(raw)
    host = p["host"]
    sub, reg, tld = split_host(host)
    ip = is_ip_host(host)
    digits_in_host = sum(c.isdigit() for c in host)
    f = {
        "url_length": len(raw),
        "domain_length": len(host),
        "num_subdomains": sub,
        "num_dots": raw.count("."),
        "num_hyphens": raw.count("-"),
        "has_ip_address": int(ip),
        "is_https": int(p["scheme"] == "https"),
        "has_at_symbol": int("@" in raw),
        "num_suspicious_keywords": len(matched_keywords(raw)),
        "has_punycode": int("xn--" in host),
        "num_digits": sum(c.isdigit() for c in raw),
        "query_length": len(p["query"]),
        "path_length": len(p["path"]),
        "char_entropy": round(shannon_entropy(raw), 4),
        "domain_digit_ratio": round(digits_in_host / len(host), 4) if host else 0.0,
        "suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "is_url_shortener": int(reg in URL_SHORTENERS or host in URL_SHORTENERS),
        "num_query_params": len([x for x in p["query"].split("&") if x]),
        "has_nonstandard_port": int(p["port"] not in (None, 80, 443)),
        "path_depth": len([x for x in p["path"].split("/") if x]),
        "num_percent_encodings": len(re.findall(r"%[0-9a-fA-F]{2}", raw)),
    }
    return {k: f[k] for k in FEATURE_NAMES}
