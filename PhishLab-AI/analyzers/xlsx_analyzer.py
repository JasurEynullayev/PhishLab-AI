"""Static XLSX analysis. Formulas are read as text and never evaluated."""
from __future__ import annotations

import html
import io
import re

import openpyxl

from core.risk_engine import AnalysisResult, build_result, make_indicator
from core.utils import extract_urls, open_zip_safely, read_member, validate_upload
from .url_analyzer import summarize_urls

MAX_CELLS = 250_000
_REL = re.compile(r"<Relationship\b([^>]*?)/?>", re.S)
_ATTR = re.compile(r'(\w+)="([^"]*)"')

# (regex, name, weight, description)
FORMULA_RULES = [
    (r"\b(EXEC|CALL|REGISTER(\.ID)?|URLDOWNLOADTOFILE|SHELL)\s*\(", "Code-execution style function", 30,
     "Functions associated with Excel 4.0 macro abuse or program execution."),
    (r"\b(WEBSERVICE|FILTERXML|RTD|MSQUERY)\s*\(", "Network data function", 15,
     "The formula can pull data from an external source when the workbook is opened."),
    (r"\bHYPERLINK\s*\(\s*\"?https?://", "HYPERLINK formula to web address", 8,
     "A formula builds a clickable link; the visible text may differ from the real target."),
    (r"\bINDIRECT\s*\(", "INDIRECT function", 3, "Builds references dynamically. Common in legitimate sheets; only noteworthy together with other signals."),
    (r"\[\d+\]|'[^']*\[[^\]]+\][^']*'!", "External workbook reference", 12, "The formula references another workbook."),
    (r"file:|\\\\[\w.\-]+\\", "File or UNC path in formula", 12, "A local or network share path is referenced."),
    (r"=\s*\w+\|'", "DDE-style formula", 25, "Formula syntax matching Dynamic Data Exchange."),
]


def analyze_xlsx(data: bytes, filename: str = "workbook.xlsx") -> AnalysisResult:
    validate_upload(filename, data, {".xlsx"})
    zf = open_zip_safely(data)
    names = zf.namelist()
    inds, details, urls = [], {}, []

    if "xl/workbook.xml" not in names:
        inds.append(make_indicator("Unusual workbook structure", "The core workbook part is missing.", 12, category="xlsx"))
    if any(n.lower().endswith("vbaproject.bin") for n in names):
        inds.append(make_indicator("VBA macro project", "A VBA project is embedded in an .xlsx file (not executed here).", 30, category="xlsx",
                                   action="Never enable macros from untrusted workbooks."))
    if any(n.startswith("xl/macrosheets/") for n in names):
        inds.append(make_indicator("Excel 4.0 macro sheets", "Legacy XLM macro sheets are present.", 30, category="xlsx"))
    ext_links = [n for n in names if n.startswith("xl/externalLinks/") and n.endswith(".xml")]
    if ext_links:
        inds.append(make_indicator("External workbook links", f"{len(ext_links)} external link part(s) found.", 12, category="xlsx"))
    emb = [n for n in names if n.startswith("xl/embeddings/")]
    if emb:
        inds.append(make_indicator("Embedded objects", f"{len(emb)} embedded object(s) found.", 15, evidence=", ".join(emb[:5]), category="xlsx"))
    if any(n.startswith("xl/activeX/") for n in names):
        inds.append(make_indicator("ActiveX controls", "ActiveX controls are embedded.", 20, category="xlsx"))

    ext_targets = []
    for n in names:
        if n.endswith(".rels"):
            xml = read_member(zf, n).decode("utf-8", "replace")
            for m in _REL.finditer(xml):
                a = dict(_ATTR.findall(m.group(1)))
                if a.get("TargetMode") == "External":
                    ext_targets.append(html.unescape(a.get("Target", "")))
    urls += [t for t in ext_targets if t.lower().startswith(("http", "ftp", "www"))]
    details["external_targets"] = ext_targets[:20]

    try:
        wb = openpyxl.load_workbook(io.BytesIO(data), data_only=False)
    except Exception as exc:
        inds.append(make_indicator("Workbook could not be parsed", "The file opened as ZIP but is not a valid workbook.", 8, evidence=type(exc).__name__, category="xlsx"))
        url_inds, rows = summarize_urls(urls, "workbook")
        return build_result(filename, "XLSX", inds + url_inds, details={"urls": rows, **details})

    sheets, hidden, formulas, cells, hits = [], [], 0, 0, {}
    char_count = 0
    for ws in wb.worksheets:
        sheets.append(ws.title)
        if ws.sheet_state != "visible":
            hidden.append((ws.title, ws.sheet_state))
        done = False
        for row in ws.iter_rows():
            for c in row:
                v = c.value
                if v is None:
                    continue
                cells += 1
                if cells > MAX_CELLS:
                    done = True
                    break
                if c.hyperlink and c.hyperlink.target:
                    urls.append(str(c.hyperlink.target))
                if isinstance(v, str):
                    if v.startswith("="):
                        formulas += 1
                        for pat, name, w, desc in FORMULA_RULES:
                            if re.search(pat, v, re.I):
                                hits.setdefault((name, w, desc), []).append(f"{ws.title}!{c.coordinate}")
                        if v.upper().count("CHAR(") >= 10:
                            hits.setdefault(("Character-code concatenation", 12, "Many CHAR() calls can assemble hidden strings."), []).append(f"{ws.title}!{c.coordinate}")
                        if len(v) > 1000:
                            hits.setdefault(("Very long formula", 8, "Unusually long formulas can hide logic."), []).append(f"{ws.title}!{c.coordinate}")
                        urls += extract_urls(v)
                    elif char_count < 200_000:
                        char_count += len(v)
                        urls += extract_urls(v)
            if done:
                break
        if done:
            inds.append(make_indicator("Cell inspection limit reached", f"Only the first {MAX_CELLS:,} cells were inspected.", 0, category="xlsx"))
            break
    for (name, w, desc), where in hits.items():
        inds.append(make_indicator(name, desc + " Presence of a formula is not proof of malicious intent.", w,
                                   evidence=f"{len(where)} cell(s), e.g. {', '.join(where[:3])}", category="xlsx"))
    for title, state in hidden:
        inds.append(make_indicator("Very hidden worksheet" if state == "veryHidden" else "Hidden worksheet",
                                   "Hidden sheets can contain data or logic the user is not shown." + (" 'Very hidden' sheets cannot be unhidden from the normal UI." if state == "veryHidden" else ""),
                                   15 if state == "veryHidden" else 8, evidence=title, category="xlsx"))
    url_inds, rows = summarize_urls(urls, "workbook")
    inds += url_inds
    details.update(sheets=sheets, formula_count=formulas, cells_inspected=min(cells, MAX_CELLS), urls=rows)
    return build_result(filename, "XLSX", inds, details=details)
