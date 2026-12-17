"""Static DOCX analysis. Macros and embedded objects are detected, never executed."""
from __future__ import annotations

import html
import io
import re

from core.patterns import text_indicators
from core.risk_engine import AnalysisResult, build_result, make_indicator
from core.utils import extract_urls, open_zip_safely, read_member, validate_upload
from .url_analyzer import summarize_urls

_REL = re.compile(r"<Relationship\b([^>]*?)/?>", re.S)
_ATTR = re.compile(r'(\w+)="([^"]*)"')
EXEC_EXT = (".exe", ".dll", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".jar", ".lnk", ".msi")


def _relationships(xml: str):
    for m in _REL.finditer(xml):
        attrs = dict(_ATTR.findall(m.group(1)))
        yield attrs.get("Type", "").rsplit("/", 1)[-1], html.unescape(attrs.get("Target", "")), attrs.get("TargetMode", "")


def analyze_docx(data: bytes, filename: str = "document.docx") -> AnalysisResult:
    validate_upload(filename, data, {".docx"})
    zf = open_zip_safely(data)
    names = zf.namelist()
    inds, details, urls = [], {}, []

    if "[Content_Types].xml" not in names or "word/document.xml" not in names:
        inds.append(make_indicator("Unusual document structure", "Required DOCX parts are missing; the file may not be a genuine Word document.",
                                   12, category="docx"))
    ctypes = read_member(zf, "[Content_Types].xml").decode("utf-8", "replace") if "[Content_Types].xml" in names else ""
    if "macroEnabled" in ctypes:
        inds.append(make_indicator("Macro-enabled content type", "The package declares a macro-enabled document type inside a .docx file.", 25, category="docx"))
    if any(n.lower().endswith("vbaproject.bin") for n in names):
        inds.append(make_indicator("VBA macro project", "A VBA project is embedded. Macros are a classic malware delivery method (not executed here).",
                                   30, category="docx", action="Never enable macros in documents from untrusted sources."))
    embeds = [n for n in names if n.startswith("word/embeddings/")]
    if embeds:
        inds.append(make_indicator("Embedded objects", f"{len(embeds)} embedded object(s) found.", 15, evidence=", ".join(embeds[:5]), category="docx"))
    if any(n.startswith("word/activeX/") for n in names):
        inds.append(make_indicator("ActiveX controls", "ActiveX controls are embedded in the document.", 20, category="docx"))
    bad = [n for n in names if n.lower().endswith(EXEC_EXT)]
    if bad:
        inds.append(make_indicator("Executable file inside package", "An executable or script file is stored in the document package.",
                                   25, evidence=", ".join(bad[:5]), category="docx"))

    # Relationships (hyperlinks, templates, OLE, external resources)
    ext_by_type: dict[str, list[str]] = {}
    for n in names:
        if n.endswith(".rels"):
            for rtype, target, mode in _relationships(read_member(zf, n).decode("utf-8", "replace")):
                if mode == "External":
                    ext_by_type.setdefault(rtype, []).append(target)
    details["external_relationships"] = {k: v[:20] for k, v in ext_by_type.items()}
    for t in ext_by_type.get("attachedTemplate", []):
        inds.append(make_indicator("Remote template reference", "The document loads a template from an external location (remote template injection technique).",
                                   35, evidence=t, category="docx", action="Do not open; external templates can pull in malicious content."))
    for t in ext_by_type.get("oleObject", []):
        inds.append(make_indicator("External OLE object link", "An embedded object is linked from an external source.", 30, evidence=t, category="docx"))
    other_ext = [t for k, v in ext_by_type.items() if k not in ("hyperlink", "attachedTemplate", "oleObject") for t in v]
    if other_ext:
        inds.append(make_indicator("External resource references", "The document references external resources (images, frames, sub-documents) that may be fetched when opened.",
                                   10, evidence="; ".join(other_ext[:3]), category="docx"))
    hyperlinks = ext_by_type.get("hyperlink", [])
    urls += hyperlinks + [t for t in other_ext if t.lower().startswith("http")]

    # Fields and text
    text = ""
    if "word/document.xml" in names:
        doc_xml = read_member(zf, "word/document.xml").decode("utf-8", "replace")
        if re.search(r"\bDDE(AUTO)?\b", doc_xml):
            inds.append(make_indicator("DDE field", "Dynamic Data Exchange fields can launch commands.", 30, category="docx"))
        if re.search(r"(INCLUDETEXT|INCLUDEPICTURE|LINK)\s+&quot;?https?://", doc_xml, re.I):
            inds.append(make_indicator("Remote include field", "A field pulls content from a remote URL.", 15, category="docx"))
        text = re.sub(r"<[^>]+>", " ", doc_xml)[:300_000]
        text = html.unescape(text)
    try:
        from docx import Document
        d = Document(io.BytesIO(data))
        cp = d.core_properties
        details["metadata"] = {"author": cp.author or "", "last_modified_by": cp.last_modified_by or "",
                               "created": str(cp.created or ""), "modified": str(cp.modified or ""), "title": cp.title or ""}
        details["paragraphs"], details["tables"] = len(d.paragraphs), len(d.tables)
    except Exception:
        inds.append(make_indicator("Document could not be parsed by python-docx", "The package opened as ZIP but is not a well-formed Word document.", 6, category="docx"))

    urls += extract_urls(text)
    url_inds, rows = summarize_urls(urls, "DOCX document")
    inds += url_inds + text_indicators(text, scale=0.8)
    details.update(hyperlink_count=len(hyperlinks), urls=rows)
    return build_result(filename, "DOCX", inds, details=details)
