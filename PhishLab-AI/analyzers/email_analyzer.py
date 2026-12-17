"""Email phishing analysis (pasted text, .eml, .txt). Attachments are listed by name only, never opened."""
from __future__ import annotations

import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr

from bs4 import BeautifulSoup

from core.feature_extractor import BRAND_KEYWORDS, lookalike_brand, split_host
from core.patterns import DANGEROUS_ATTACHMENT, text_indicators
from core.risk_engine import AnalysisResult, build_result, make_indicator
from core.utils import MAX_UPLOAD_BYTES, ValidationError, extract_urls
from .url_analyzer import summarize_urls

_HEADER_START = re.compile(rb"^(From|Received|Return-Path|Delivered-To|Subject|Date|MIME-Version|Message-ID|To|Reply-To):", re.I | re.M)
_AUTH = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(\w+)", re.I)
DANGEROUS_EXT = (".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd", ".com", ".pif", ".lnk", ".iso", ".img", ".jar", ".msi", ".hta")
MACRO_EXT = (".docm", ".xlsm", ".pptm")


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(">") if "@" in addr else ""


def _reg(domain: str) -> str:
    return split_host(domain)[1]


def analyze_email(content: bytes | str, filename: str = "pasted email") -> AnalysisResult:
    raw = content.encode("utf-8", "replace") if isinstance(content, str) else content
    if not raw or not raw.strip():
        raise ValidationError("The email content is empty.")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise ValidationError("The email exceeds the size limit.")

    has_headers = bool(_HEADER_START.search(raw[:4000]))
    inds, details = [], {"headers_parsed": has_headers}
    body_text, body_html, attachments = "", "", []
    msg = None
    if has_headers:
        try:
            msg = BytesParser(policy=policy.default).parsebytes(raw)
        except Exception:
            msg = None
    if msg is not None:
        for part in msg.walk():
            if part.is_multipart():
                continue
            fn = part.get_filename()
            if fn:
                attachments.append(str(fn))
                continue
            try:
                ctype = part.get_content_type()
                if ctype == "text/plain":
                    body_text += part.get_content()
                elif ctype == "text/html":
                    body_html += part.get_content()
            except Exception:
                continue
    else:
        body_text = raw.decode("utf-8", "replace")
    if not (body_text or body_html) and not attachments:
        raise ValidationError("No readable email body was found.")

    html_text, hrefs, mismatches = "", [], []
    if body_html:
        soup = BeautifulSoup(body_html, "html.parser")
        html_text = soup.get_text(" ", strip=True)
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            hrefs.append(href)
            txt = a.get_text(" ", strip=True)
            if re.match(r"(?i)^(https?://|www\.)", txt) and href.lower().startswith("http"):
                d1 = _reg(split_host((re.sub(r"(?i)^https?://", "", txt).split("/")[0]).lower())[1] or "")
                d2 = _reg((re.sub(r"(?i)^https?://", "", href).split("/")[0].split("@")[-1].split(":")[0]).lower())
                if d1 and d2 and d1 != d2:
                    mismatches.append(f"{txt[:50]} -> {href[:60]}")
    text = (body_text + "\n" + html_text)

    # ---- Header analysis ----
    if msg is not None:
        name, addr = parseaddr(str(msg.get("From", "")))
        domain = _domain(addr)
        reply = [a for _, a in getaddresses([str(msg.get("Reply-To", ""))]) if a]
        rpath = parseaddr(str(msg.get("Return-Path", "")))[1]
        details["headers"] = {"from": f"{name} <{addr}>".strip(), "reply_to": ", ".join(reply), "return_path": rpath,
                              "subject": str(msg.get("Subject", ""))[:200], "date": str(msg.get("Date", ""))[:80],
                              "to": str(msg.get("To", ""))[:200]}
        if not addr:
            inds.append(make_indicator("Missing sender address", "The From header has no valid address.", 10, category="email"))
        m = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", name)
        if m and domain and _reg(m.group(1).lower()) != _reg(domain):
            inds.append(make_indicator("Display name contains a different email address", "The visible sender name shows an address on another domain than the real sender.", 25,
                                       evidence=f"{name} <{addr}>", category="email", action="Check the real sender address, not only the display name."))
        lname = name.lower()
        for b in BRAND_KEYWORDS:
            if b in lname and b not in _reg(domain).split(".")[0]:
                inds.append(make_indicator("Possible brand impersonation", f"The display name mentions '{b}' but the sender domain is unrelated.", 22,
                                           evidence=f"{name} <{addr}>", category="email"))
                break
        if reply and domain and any(_reg(_domain(r)) != _reg(domain) for r in reply):
            inds.append(make_indicator("Reply-To differs from sender", "Replies would go to a different domain than the sender, a common phishing setup.", 18,
                                       evidence=f"From {addr} / Reply-To {', '.join(reply)}", category="email"))
        if rpath and domain and _reg(_domain(rpath)) != _reg(domain):
            inds.append(make_indicator("Return-Path domain differs", "The envelope sender differs from the From domain. This can be legitimate for mailing services.", 6, evidence=rpath, category="email"))
        if "xn--" in domain:
            inds.append(make_indicator("Punycode sender domain", "The sender domain uses punycode, which can hide look-alike characters.", 12, evidence=domain, category="email"))
        look = lookalike_brand(domain)
        if look:
            inds.append(make_indicator("Look-alike sender domain", f"The sender domain resembles '{look}' using character substitution.", 25, evidence=domain, category="email"))

        # Authentication headers: reported values only, NOT verified here
        obs = []
        for h in ("Authentication-Results", "Received-SPF", "ARC-Authentication-Results"):
            for v in msg.get_all(h, []):
                for mech, res in _AUTH.findall(str(v)):
                    obs.append({"mechanism": mech.lower(), "result": res.lower(), "source_header": h})
        if not obs and "Received-SPF" in msg:
            obs.append({"mechanism": "spf", "result": str(msg["Received-SPF"]).split()[0].lower(), "source_header": "Received-SPF"})
        details["authentication_header_observations"] = obs
        fails = [o for o in obs if o["result"] in ("fail", "softfail", "permerror", "temperror")]
        if fails:
            inds.append(make_indicator("Authentication header reports failure", "A header written by a receiving server states that "
                                       + ", ".join(f"{o['mechanism'].upper()}={o['result']}" for o in fails)
                                       + ". PhishLab AI did not verify this itself; it only reads what the header says.", 15, category="email"))
        elif obs:
            inds.append(make_indicator("Authentication headers present", "Headers state " + ", ".join(f"{o['mechanism'].upper()}={o['result']}" for o in obs)
                                       + ". These are header observations, not verified results; headers can be forged by the sender.", 0, category="email"))
        else:
            inds.append(make_indicator("No authentication headers", "No SPF/DKIM/DMARC results were found in the headers, so authentication status is unknown.", 0, category="email"))

    # ---- Content analysis ----
    inds += text_indicators(text)
    mentioned = DANGEROUS_ATTACHMENT.findall(text)
    if re.search(r"(?i)\battach(ed|ment)|\bəlavə\b|вложен", text) and mentioned:
        inds.append(make_indicator("Risky attachment mentioned", "The text refers to an attachment with a file type that is commonly abused.", 10, evidence=", ".join(sorted({m for m in mentioned}))[:200], category="email"))
    for fn in attachments:
        low = fn.lower()
        if low.endswith(DANGEROUS_EXT) or re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.(exe|scr|js|vbs|bat|cmd|lnk|com)$", low):
            inds.append(make_indicator("Dangerous attachment type", "An attached file has an executable or disguised (double) extension.", 25, evidence=fn, category="email",
                                       action="Do not open the attachment."))
        elif low.endswith(MACRO_EXT) or low.endswith((".html", ".htm", ".zip", ".rar", ".7z")):
            inds.append(make_indicator("Attachment type often abused", "Macro-enabled files, HTML files and archives are frequent phishing carriers.", 12, evidence=fn, category="email"))
    if mismatches:
        inds.append(make_indicator("Link text differs from destination", "A link shows one address but points to another.", 20, evidence="; ".join(mismatches[:2]), category="email"))

    urls = extract_urls(text) + [h for h in hrefs if h.lower().startswith(("http", "www"))]
    url_inds, rows = summarize_urls(urls, "email")
    inds += url_inds
    details.update(attachments=attachments, urls=rows, body_length=len(text))
    return build_result(filename, "Email", inds, details=details)
