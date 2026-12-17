"""Static HTML analysis. The page is parsed as text and never rendered or executed."""
from __future__ import annotations

import re
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from core.feature_extractor import split_host
from core.patterns import text_indicators
from core.risk_engine import AnalysisResult, build_result, make_indicator
from core.utils import extract_urls, validate_upload
from .url_analyzer import summarize_urls

JS_RULES = [
    (r"\beval\s*\(", "eval()", 10), (r"\batob\s*\(", "atob() decoding", 8), (r"\bunescape\s*\(", "unescape()", 8),
    (r"String\.fromCharCode", "String.fromCharCode", 8), (r"document\.write\s*\(", "document.write()", 6),
    (r"new\s+Function\s*\(", "new Function()", 10), (r"\b_0x[0-9a-f]{3,}\b", "obfuscator-style identifiers (_0x...)", 12),
    (r"(\\x[0-9a-fA-F]{2}){10,}", "long hex-escaped strings", 10), (r"[A-Za-z0-9+/=]{300,}", "very long encoded blob", 8),
    (r"(window\.|document\.)?location(\.href|\.replace|\.assign)?\s*(=|\()", "script-driven redirect", 10),
    (r"document\.cookie", "cookie access", 8), (r"addEventListener\s*\(\s*['\"]key(down|press|up)", "keystroke listener", 12),
]
HIDDEN_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(\.0+)?\b|(width|height)\s*:\s*0(px)?\b", re.I)


def _domain(url: str) -> str:
    try:
        host = (urlparse(url if "://" in url else "//" + url).hostname or "").lower()
    except ValueError:
        return ""
    return split_host(host)[1]


def analyze_html(data: bytes, filename: str = "page.html") -> AnalysisResult:
    validate_upload(filename, data, {".html", ".htm"})
    raw = data.decode("utf-8", errors="replace")
    soup = BeautifulSoup(raw, "html.parser")
    inds, details = [], {}

    # JavaScript
    scripts = soup.find_all("script")
    js = "\n".join(s.get_text() for s in scripts)[:500_000] + "\n" + " ".join(
        v for t in soup.find_all(True) for k, v in t.attrs.items() if k.startswith("on") and isinstance(v, str))
    found = []
    for pat, name, w in JS_RULES:
        if re.search(pat, js):
            found.append((name, w))
    if found:
        for name, w in found:
            inds.append(make_indicator(f"Suspicious JavaScript pattern: {name}", "This pattern appears in many obfuscated or redirecting scripts. It can also occur in legitimate code.", w, category="html"))
    ext_scripts = [s["src"] for s in scripts if s.get("src", "").startswith(("http", "//"))]
    if ext_scripts:
        doms = sorted({_domain(s) for s in ext_scripts})
        inds.append(make_indicator("External scripts", "Scripts are loaded from external domains.", 6, evidence=", ".join(doms[:5]), category="html"))

    # Forms
    forms = soup.find_all("form")
    pw = soup.find_all("input", attrs={"type": re.compile("^password$", re.I)})
    if pw:
        inds.append(make_indicator("Password input field", "The page asks for a password, which is typical for credential-harvesting pages.", 20, evidence=f"{len(pw)} password field(s)", category="html",
                                   action="Never type credentials into a page received as a file or link."))
    for f in forms:
        act = (f.get("action") or "").strip()
        if act.lower().startswith(("http://", "https://", "//")):
            inds.append(make_indicator("Form posts to external URL", "Form data would be sent to an external server.", 15 if pw else 8, evidence=act[:150], category="html"))
            if act.lower().startswith("http://"):
                inds.append(make_indicator("Form posts over HTTP", "Form data would be sent unencrypted.", 8, evidence=act[:150], category="html"))
            break
    hidden_inputs = soup.find_all("input", attrs={"type": re.compile("^hidden$", re.I)})
    if len(hidden_inputs) >= 5:
        inds.append(make_indicator("Many hidden form inputs", "Several hidden inputs can carry tracking or pre-filled data.", 4, evidence=f"{len(hidden_inputs)} hidden inputs", category="html"))

    # Hidden elements and iframes
    hidden = [t for t in soup.find_all(True) if t.get("hidden") is not None or HIDDEN_STYLE.search(t.get("style", "") or "")]
    if hidden:
        risky = any(t.name in ("iframe", "form", "a", "script") for t in hidden)
        inds.append(make_indicator("Hidden elements", "Elements are hidden from view, sometimes to conceal content.", 10 if risky else 4, evidence=f"{len(hidden)} hidden element(s)", category="html"))
    iframes = soup.find_all("iframe")
    if iframes:
        sus = [i for i in iframes if i.get("src", "").startswith(("http", "//", "data:")) or HIDDEN_STYLE.search(i.get("style", "") or "") or i.get("width") in ("0", "1") or i.get("height") in ("0", "1")]
        inds.append(make_indicator("Suspicious iframe" if sus else "iframe present", "An embedded frame loads other content" + (", and it is external or hidden." if sus else "."), 18 if sus else 6,
                                   evidence="; ".join((i.get("src") or "")[:100] for i in iframes[:3]), category="html"))

    # Redirects
    for m in soup.find_all("meta", attrs={"http-equiv": re.compile("^refresh$", re.I)}):
        content = m.get("content", "")
        mm = re.search(r"url\s*=\s*(\S+)", content, re.I)
        if mm:
            inds.append(make_indicator("Meta refresh redirect", "The page automatically redirects the browser.", 15 if mm.group(1).lower().startswith(("http", "//")) else 6, evidence=content[:150], category="html"))
            break
    base = soup.find("base", href=True)
    if base and base["href"].lower().startswith("http"):
        inds.append(make_indicator("External <base> URL", "A base URL changes how all relative links resolve.", 6, evidence=base["href"][:120], category="html"))

    # Links
    mismatches, js_links = [], 0
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href.lower().startswith(("javascript:", "data:")):
            js_links += 1
        txt = a.get_text(" ", strip=True)
        if re.match(r"(?i)^(https?://|www\.)", txt) and href.lower().startswith("http") and _domain(txt) and _domain(txt) != _domain(href):
            mismatches.append(f"{txt[:50]} -> {href[:60]}")
    if mismatches:
        inds.append(make_indicator("Link text differs from destination", "A link displays one address but points to another.", 15, evidence="; ".join(mismatches[:2]), category="html"))
    if js_links:
        inds.append(make_indicator("javascript:/data: links", "Links execute script or embed content directly.", 10, evidence=f"{js_links} link(s)", category="html"))

    # External resources
    res = [t.get("src") or t.get("href") for t in soup.find_all(["img", "link", "source", "video", "audio"]) if (t.get("src") or t.get("href") or "").startswith(("http", "//"))]
    details["external_resources"] = len(res)
    if len(res) >= 10:
        inds.append(make_indicator("Many external resources", "The page loads many resources from other hosts.", 4, evidence=f"{len(res)} resources", category="html"))

    urls = extract_urls(raw) + [a["href"] for a in soup.find_all("a", href=True) if a["href"].lower().startswith(("http", "www"))]
    text = soup.get_text(" ", strip=True)
    url_inds, rows = summarize_urls(urls, "HTML file")
    inds += url_inds + text_indicators(text, scale=0.8)
    details.update(title=(soup.title.string.strip() if soup.title and soup.title.string else ""), forms=len(forms), scripts=len(scripts), iframes=len(iframes), urls=rows)
    return build_result(filename, "HTML", inds, details=details)
