"""URL threat analysis: transparent rule engine + optional ML (hybrid).

URLs are analysed purely as strings. They are never opened, resolved or fetched.
"""
from __future__ import annotations

from core import predictor
from core.feature_extractor import (EXECUTABLE_EXTENSIONS, brand_impersonation, extract_url_features,
                                    is_ip_host, lookalike_brand, matched_keywords, parse_url, split_host)
from core.risk_engine import (HIGH, MEDIUM, AnalysisResult, Indicator, build_result, classify_score,
                              combine_weights, level_rank, make_indicator)

MAX_URL_LENGTH = 4096
MAX_EMBEDDED_URLS = 25


def _rule_indicators(url: str, p: dict, f: dict) -> list[Indicator]:
    host = p["host"]
    inds: list[Indicator] = []
    add = lambda *a, **k: inds.append(make_indicator(*a, category="url", **k))

    if f["has_ip_address"]:
        add("IP address used as host", "The link points to a raw IP address instead of a domain name; legitimate services rarely do this.",
            25, evidence=host, action="Do not open links that use raw IP addresses.")
    if f["has_at_symbol"]:
        add("'@' symbol in URL", "Text before '@' is treated as credentials, so the real destination is the part after it. Attackers use this to disguise the target.",
            20, evidence=url[:120])
    if p["scheme"] == "http":
        add("Unencrypted HTTP", "The link does not use HTTPS, so traffic is not encrypted and the site identity is not verified.", 8)
    if f["has_punycode"]:
        add("Punycode (IDN) domain", "The domain uses punycode ('xn--'), which can hide look-alike Unicode characters (homograph attack).",
            18, evidence=host)
    brand = brand_impersonation(host)
    if brand:
        add("Brand name in unrelated domain", f"The host contains '{brand}' but the registered domain is not the brand's own, a common impersonation pattern.",
            22, evidence=host, action="Type the brand's official address manually instead of following the link.")
    look = lookalike_brand(host)
    if look:
        add("Look-alike brand domain", f"The domain resembles '{look}' using character substitution (for example 0/o, 1/l, rn/m).",
            25, evidence=host)
    if f["is_url_shortener"]:
        add("URL shortener", "The final destination is hidden behind a shortening service.", 12,
            evidence=host, action="Expand shortened links with a trusted preview tool before opening.")
    if f["suspicious_tld"]:
        add("Frequently abused TLD", "The top-level domain is commonly associated with low-cost or abused registrations. This alone is not proof of abuse.", 10, evidence=host)
    n = f["num_subdomains"]
    if n >= 3:
        add("Many subdomains", f"The host has {n} subdomain levels; long chains can be used to bury the real domain.", 16 if n >= 5 else 10, evidence=host)
    kws = matched_keywords(url)
    if kws:
        add("Suspicious keywords", "The URL contains words typical for credential-harvesting pages.",
            min(25, 6 + 5 * (len(kws) - 1)), evidence=", ".join(kws))
    if f["url_length"] > 75:
        add("Long URL", f"The URL has {int(f['url_length'])} characters; long URLs can hide the real destination.", 10 if f["url_length"] > 120 else 6)
    if f["num_hyphens"] >= 4 and host.count("-") >= 3:
        add("Many hyphens in domain", "Several hyphens in the domain are frequent in made-up impersonation domains.", 8, evidence=host)
    if f["domain_digit_ratio"] > 0.3 and not f["has_ip_address"]:
        add("Digit-heavy domain", "A large share of the domain consists of digits.", 8, evidence=host)
    if f["char_entropy"] >= 5.0:
        add("High character entropy", "The URL looks random, which may indicate generated or obfuscated content (heuristic).", 8)
    if f["query_length"] > 100:
        add("Long query string", f"The query string is {int(f['query_length'])} characters long.", 6)
    if f["has_nonstandard_port"]:
        add("Non-standard port", f"The URL uses port {p['port']}, unusual for ordinary websites.", 8)
    if f["num_percent_encodings"] >= 5:
        add("Heavy percent-encoding", "Many encoded characters can be used to obfuscate the real content.", 6)
    if "http://" in p["query"].lower() or "https://" in p["query"].lower() or "//" in p["path"].lstrip("/"):
        add("Embedded URL / possible redirect", "Another URL is embedded in the path or query, which may indicate an open redirect.", 10)
    if p["path"].lower().endswith(EXECUTABLE_EXTENSIONS):
        add("Link to executable file type", "The path points to a file type that can run code when opened.", 15, evidence=p["path"][-80:],
            action="Never download or run executable files from unverified links.")
    return inds


def analyze_url(url: str, use_ml: bool = True, scan_type: str = "URL", explain: bool = False,
                target: str | None = None) -> AnalysisResult:
    """Analyse a URL string. Raises ValueError for invalid input."""
    url = (url or "").strip()
    if not url:
        raise ValueError("URL is empty.")
    if len(url) > MAX_URL_LENGTH:
        raise ValueError(f"URL is longer than {MAX_URL_LENGTH} characters.")
    if any(c.isspace() for c in url):
        raise ValueError("URL must not contain whitespace.")
    p = parse_url(url)
    if not p["host"]:
        raise ValueError("Could not determine a host name in the URL.")

    f = extract_url_features(url)
    inds = _rule_indicators(url, p, f)
    rule_score = combine_weights(i.weight for i in inds)

    ml: dict = {"available": False, "reason": "ML analysis disabled."}
    score, shap_vals = rule_score, None
    if use_ml:
        pred = predictor.predict_url(f)
        status = predictor.get_status()
        if pred:
            score = predictor.blend(rule_score, pred["phishing_probability"])
            ml = {"available": True, **pred, "metrics": status.get("metrics", {}),
                  "note": "Probability is the model's output on its training distribution; it is not a guarantee of real-world safety."}
            if explain:
                shap_vals = predictor.explain_url(f)
        else:
            ml = {"available": False, "reason": status["reason"]}

    details = {
        "rule_score": rule_score, "hybrid": bool(ml.get("available")), "features": f,
        "parsed": {"scheme": p["scheme"] or "(none)", "host": p["host"], "registered_domain": split_host(p["host"])[1],
                   "path": p["path"], "is_ip": is_ip_host(p["host"])},
        "urls": [{"url": url[:300], "score": score, "level": classify_score(score)}],
        "shap": shap_vals[:10] if shap_vals else None,
    }
    return build_result(target or url, scan_type, inds, details=details, ml=ml, score_override=score)


def summarize_urls(urls: list[str], context: str) -> tuple[list[Indicator], list[dict]]:
    """Analyse URLs found inside a file/email and return (indicators, rows)."""
    uniq = list(dict.fromkeys(urls))
    rows: list[dict] = []
    for u in uniq[:MAX_EMBEDDED_URLS]:
        try:
            r = analyze_url(u, scan_type="Embedded URL")
            rows.append({"url": u[:300], "score": r.score, "level": r.level,
                         "indicators": [i.name for i in r.indicators if i.weight > 0][:4]})
        except ValueError:
            rows.append({"url": u[:300], "score": 0, "level": "UNPARSEABLE", "indicators": ["Could not parse"]})
    inds: list[Indicator] = []
    if not uniq:
        return inds, rows
    high = [r for r in rows if level_rank(r["level"]) >= level_rank(HIGH)]
    med = [r for r in rows if level_rank(r["level"]) == level_rank(MEDIUM)]
    if high:
        inds.append(make_indicator("High-risk URLs embedded", f"{len(high)} URL(s) in the {context} received a high risk assessment.",
                                   20, evidence="; ".join(r["url"] for r in high[:3]), category="url",
                                   action="Do not visit the embedded links."))
    elif med:
        inds.append(make_indicator("Suspicious URLs embedded", f"{len(med)} URL(s) in the {context} show suspicious characteristics.",
                                   10, evidence="; ".join(r["url"] for r in med[:3]), category="url"))
    extra = f" (first {MAX_EMBEDDED_URLS} analysed)" if len(uniq) > MAX_EMBEDDED_URLS else ""
    inds.append(make_indicator("URLs found", f"{len(uniq)} unique URL(s) found in the {context}{extra}.", 0,
                               evidence="; ".join(uniq[:5]), category="url"))
    return inds, rows
