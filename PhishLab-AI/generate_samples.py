"""Generate harmless EDUCATIONAL TEST FILES for demonstrating PhishLab AI.

None of these files contain real malware. They only contain suspicious-looking *patterns*
(reserved .test domains, RFC 5737 documentation IP addresses, a harmless JavaScript alert).

Usage:  python generate_samples.py          -> writes files into ./samples/
"""
from __future__ import annotations

import io
import sys
from pathlib import Path

import cv2
import numpy as np
from openpyxl import Workbook

SAMPLE_URLS = [
    "https://www.wikipedia.org/wiki/Computer_network",
    "http://secure-paypal-login.example.test/verify/account?session=1",
    "http://paypal.com.account-verify.example.test@203.0.113.7/login",
    "http://xn--pypal-4ve.example.test/update/password",
]
QR_TEST_URL = "http://secure-login.verify-account.example.test/confirm"


def _pdf_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pdf(lines: list[str], link: str | None = None, javascript: bool = False) -> bytes:
    """Hand-built minimal PDF (no external library needed)."""
    content = "BT /F1 12 Tf 72 720 Td 16 TL " + " ".join(f"({_pdf_escape(l)}) Tj T*" for l in lines) + " ET"
    objs = {}
    open_action = " /OpenAction 7 0 R" if javascript else ""
    objs[1] = f"<< /Type /Catalog /Pages 2 0 R{open_action} >>"
    objs[2] = "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"
    annots = " /Annots [6 0 R]" if link else ""
    objs[3] = f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >>{annots} >>"
    objs[4] = f"<< /Length {len(content)} >>\nstream\n{content}\nendstream"
    objs[5] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    if link:
        objs[6] = f"<< /Type /Annot /Subtype /Link /Rect [72 560 400 580] /Border [0 0 0] /A << /S /URI /URI ({_pdf_escape(link)}) >> >>"
    if javascript:
        objs[7] = "<< /S /JavaScript /JS (app.alert\\(\"EDUCATIONAL TEST FILE - harmless\"\\);) >>"
    out = b"%PDF-1.4\n"
    offsets = {}
    for n in sorted(objs):
        offsets[n] = len(out)
        out += f"{n} 0 obj\n{objs[n]}\nendobj\n".encode("latin-1")
    xref = len(out)
    size = max(objs) + 1
    out += f"xref\n0 {size}\n0000000000 65535 f \n".encode()
    for n in range(1, size):
        out += (f"{offsets[n]:010d} 00000 n \n" if n in offsets else "0000000000 65535 f \n").encode()
    out += f"trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return out


def _docx() -> bytes:
    from docx import Document
    from docx.opc.constants import RELATIONSHIP_TYPE as RT
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    d = Document()
    d.add_heading("EDUCATIONAL TEST FILE - not malware", level=1)
    p = d.add_paragraph("Your account will be suspended. Please verify your account immediately: ")
    rid = p.part.relate_to("http://secure-login.verify-account.example.test/confirm", RT.HYPERLINK, is_external=True)
    hl = OxmlElement("w:hyperlink")
    hl.set(qn("r:id"), rid)
    run = OxmlElement("w:r")
    t = OxmlElement("w:t")
    t.text = "Click here"
    run.append(t)
    hl.append(run)
    p._p.append(hl)
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


def _xlsx() -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Report"
    ws["A1"] = "EDUCATIONAL TEST FILE - not malware"
    ws["A2"] = '=HYPERLINK("http://secure-login.example.test/verify","Open report")'
    ws["A3"] = '=WEBSERVICE("http://203.0.113.10/data.txt")'
    ws["A4"] = "=SUM(1,2,3)"
    hidden = wb.create_sheet("Hidden_Data")
    hidden["A1"] = "hidden test cell"
    hidden.sheet_state = "hidden"
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


HTML_SAMPLE = """<!DOCTYPE html>
<html><head><title>EDUCATIONAL TEST FILE - Account verification</title>
<meta http-equiv="refresh" content="30; url=http://redirect.example.test/login"></head>
<body>
<!-- Harmless test page: contains suspicious-looking PATTERNS only. -->
<h1>Verify your account immediately</h1>
<form action="http://203.0.113.9/collect.php" method="post">
  <input type="text" name="user"><input type="password" name="pass"><button>Sign in</button>
</form>
<iframe src="http://frame.example.test/x" style="display:none" width="0" height="0"></iframe>
<a href="http://evil.example.test/login">https://www.mybank.example.com/secure</a>
<script>var s = atob("RURVQ0FUSU9OQUwgVEVTVA=="); eval("var x = 1;");</script>
</body></html>
"""

EML_SAMPLE = """From: "PayPal Support" <security@paypa1-alerts.example.net>
Reply-To: helpdesk@another-domain.example.org
Return-Path: <bounce@mailer.example.test>
To: student@example.test
Subject: URGENT: Your account will be suspended
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <test-1@example.test>
Authentication-Results: mx.example.test; spf=fail smtp.mailfrom=paypa1-alerts.example.net; dkim=none
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

EDUCATIONAL TEST EMAIL - not a real message.

Dear customer,

We detected unusual activity. Please verify your account and confirm your password immediately,
otherwise your account will be suspended within 24 hours.
Log in here: http://secure-paypal-login.example.test/verify?id=1
See the attached invoice.pdf.exe for the outstanding balance and pay now.
"""


def _qr_png(text: str) -> bytes:
    if not hasattr(cv2, "QRCodeEncoder"):
        raise RuntimeError("This OpenCV build has no QRCodeEncoder; QR sample cannot be generated.")
    qr = cv2.QRCodeEncoder.create().encode(text)
    qr = cv2.copyMakeBorder(qr, 4, 4, 4, 4, cv2.BORDER_CONSTANT, value=255)
    qr = cv2.resize(qr, None, fx=8, fy=8, interpolation=cv2.INTER_NEAREST)
    ok, buf = cv2.imencode(".png", qr)
    return buf.tobytes()


def build_samples() -> list[dict]:
    """Return sample files as dicts with name, data and description."""
    samples = [
        {"name": "sample_normal.pdf", "data": _build_pdf(["EDUCATIONAL TEST FILE", "This is an ordinary, harmless document."]),
         "description": "Normal PDF"},
        {"name": "sample_suspicious.pdf", "data": _build_pdf(["EDUCATIONAL TEST FILE - not malware", "Please verify your account immediately."],
                                                           link="http://secure-login.verify-account.example.test/confirm", javascript=True),
         "description": "PDF with a test URL and a harmless JavaScript OpenAction"},
        {"name": "sample_hyperlink.docx", "data": _docx(), "description": "DOCX with a test hyperlink"},
        {"name": "sample_formulas.xlsx", "data": _xlsx(), "description": "XLSX with external-link-like formulas and a hidden sheet"},
        {"name": "sample_phishing_page.html", "data": HTML_SAMPLE.encode(), "description": "HTML with suspicious-looking patterns"},
        {"name": "sample_phishing_email.eml", "data": EML_SAMPLE.encode(), "description": "Phishing-style email"},
    ]
    try:
        samples.append({"name": "sample_qr_url.png", "data": _qr_png(QR_TEST_URL), "description": "QR code encoding a test URL"})
    except RuntimeError as exc:
        print("Warning:", exc, file=sys.stderr)
    return samples


def main() -> None:
    out = Path(__file__).parent / "samples"
    out.mkdir(exist_ok=True)
    for s in build_samples():
        (out / s["name"]).write_bytes(s["data"])
        print(f"created samples/{s['name']}  - {s['description']}")
    print("\nAll files are harmless educational test files, not real malware.")


if __name__ == "__main__":
    main()
