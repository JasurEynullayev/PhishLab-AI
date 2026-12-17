"""Static PDF analysis. The document is parsed, never rendered or executed."""
from __future__ import annotations

import io
import re

from pypdf import PdfReader

from core.patterns import text_indicators
from core.risk_engine import AnalysisResult, build_result, make_indicator
from core.utils import extract_urls, validate_upload
from .url_analyzer import summarize_urls

MAX_PAGES_TEXT = 30
MAX_PAGES_ANNOTS = 100

# (regex, name, weight, description)
RAW_TOKENS = [
    (rb"/JavaScript\b|/JS\b", "JavaScript indicators", 25,
     "The PDF contains JavaScript keywords. Scripts in PDFs are a frequent exploitation vector, although some forms use them legitimately."),
    (rb"/OpenAction\b|/AA\b", "Automatic action on open", 12,
     "An OpenAction/additional-action entry can run an action as soon as the document is opened."),
    (rb"/Launch\b", "Launch action", 30, "A Launch action can start an external program or file."),
    (rb"/EmbeddedFile\b", "Embedded file", 18, "The PDF embeds another file, which could be a hidden payload."),
    (rb"/SubmitForm\b", "Form submission action", 12, "The PDF can submit form data to an external address."),
    (rb"/RichMedia\b", "Rich media content", 15, "Embedded Flash/media objects are rarely needed in legitimate documents."),
    (rb"/XFA\b", "XFA form", 6, "XFA forms are dynamic and have historically been abused."),
]


def _resolve(obj):
    try:
        return obj.get_object() if hasattr(obj, "get_object") else obj
    except Exception:
        return None


def analyze_pdf(data: bytes, filename: str = "document.pdf") -> AnalysisResult:
    validate_upload(filename, data, {".pdf"})
    inds, details = [], {}

    # 1) Raw keyword scan (works even when the structure is damaged)
    raw_counts = {}
    for pat, name, weight, desc in RAW_TOKENS:
        n = len(re.findall(pat, data))
        if n:
            raw_counts[name] = n
            inds.append(make_indicator(name, desc, weight, evidence=f"{n} occurrence(s) in raw file", category="pdf"))
    obf = len(re.findall(rb"/[A-Za-z]*#[0-9A-Fa-f]{2}", data))
    if obf:
        inds.append(make_indicator("Obfuscated PDF names", "Hex-escaped names (#xx) can hide keywords from simple scanners.",
                                   8, evidence=f"{obf} occurrence(s)", category="pdf"))
    urls = [m.decode("latin-1") for m in re.findall(rb"/URI\s*\(([^)]{1,500})\)", data)]

    # 2) Structural analysis with pypdf
    text = ""
    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            try:
                ok = reader.decrypt("")
            except Exception:
                ok = 0
            if not ok:
                inds.append(make_indicator("Encrypted PDF", "The document is password-protected, so its content could not be inspected.",
                                           5, category="pdf"))
                raise StopIteration
        details["pages"] = len(reader.pages)
        meta = reader.metadata
        details["metadata"] = {k.lstrip("/"): str(v)[:200] for k, v in (meta or {}).items()} if meta else {}

        root = _resolve(reader.trailer["/Root"])
        if root is not None:
            names = _resolve(root.get("/Names")) or {}
            if "/JavaScript" in names:
                inds.append(make_indicator("Document-level JavaScript", "A JavaScript name tree is defined in the document catalog.",
                                           10, category="pdf"))
            if "/EmbeddedFiles" in names:
                inds.append(make_indicator("Embedded files tree", "The catalog declares embedded files.", 8, category="pdf"))
            oa = _resolve(root.get("/OpenAction"))
            if isinstance(oa, dict) and str(oa.get("/S")) in ("/JavaScript", "/Launch"):
                inds.append(make_indicator("OpenAction runs script/program", f"OpenAction type is {oa.get('/S')}.", 15, category="pdf",
                                           action="Do not open this PDF in a viewer with scripting enabled."))

        n_widgets, att, link_count = 0, 0, 0
        for page in list(reader.pages)[:MAX_PAGES_ANNOTS]:
            for a in (_resolve(page.get("/Annots")) or []):
                a = _resolve(a)
                if not isinstance(a, dict):
                    continue
                sub = str(a.get("/Subtype"))
                act = _resolve(a.get("/A"))
                if sub == "/Link":
                    link_count += 1
                if isinstance(act, dict) and "/URI" in act:
                    urls.append(str(act["/URI"]))
                if sub == "/Widget":
                    n_widgets += 1
                if sub == "/FileAttachment":
                    att += 1
        details["link_annotations"], details["form_fields"] = link_count, n_widgets
        if att:
            inds.append(make_indicator("File attachment annotation", f"{att} file attachment annotation(s) found.", 12, category="pdf"))

        parts = []
        for page in list(reader.pages)[:MAX_PAGES_TEXT]:
            try:
                parts.append(page.extract_text() or "")
            except Exception:
                continue
            if sum(map(len, parts)) > 200_000:
                break
        text = "\n".join(parts)
        details["text_extracted_chars"] = len(text)
    except StopIteration:
        pass
    except Exception as exc:
        inds.append(make_indicator("Malformed PDF structure", "The PDF could not be fully parsed. Damaged structure is sometimes used to evade scanners.",
                                   8, evidence=type(exc).__name__, category="pdf"))

    urls += extract_urls(text)
    url_inds, rows = summarize_urls(urls, "PDF")
    inds += url_inds + text_indicators(text, scale=0.8)
    details.update(raw_keyword_counts=raw_counts, urls=rows)
    return build_result(filename, "PDF", inds, details=details)
