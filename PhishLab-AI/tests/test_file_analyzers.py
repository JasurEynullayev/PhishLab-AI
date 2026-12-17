import io
import zipfile

import pytest

from analyzers import (analyze_docx, analyze_email, analyze_html, analyze_pdf, analyze_qr, analyze_upload, analyze_xlsx)
from analyzers.qr_analyzer import NoQRCodeFound
from core import predictor
from core.risk_engine import LOW, MEDIUM, level_rank
from core.utils import MAX_UPLOAD_BYTES, ValidationError
from generate_samples import QR_TEST_URL, build_samples


@pytest.fixture(autouse=True)
def _no_model(tmp_path):
    predictor.set_model_dir(tmp_path)
    yield
    predictor.set_model_dir(None)


@pytest.fixture(scope="module")
def samples():
    return {s["name"]: s["data"] for s in build_samples()}


def names(res):
    return {i.name for i in res.indicators}


def test_normal_pdf_is_low(samples):
    r = analyze_pdf(samples["sample_normal.pdf"], "sample_normal.pdf")
    assert r.level == LOW and r.details["pages"] == 1


def test_suspicious_pdf(samples):
    r = analyze_pdf(samples["sample_suspicious.pdf"], "sample_suspicious.pdf")
    assert {"JavaScript indicators", "Automatic action on open"} <= names(r)
    assert any("secure-login.verify-account.example.test" in u["url"] for u in r.details["urls"])
    assert level_rank(r.level) >= level_rank(MEDIUM)


def test_docx_hyperlink(samples):
    r = analyze_docx(samples["sample_hyperlink.docx"], "x.docx")
    assert r.details["hyperlink_count"] == 1
    assert any("example.test" in u["url"] for u in r.details["urls"])


def test_xlsx_formulas_and_hidden_sheet(samples):
    r = analyze_xlsx(samples["sample_formulas.xlsx"], "x.xlsx")
    n = names(r)
    assert "Hidden worksheet" in n and "Network data function" in n
    assert r.details["formula_count"] == 3


def test_html_indicators(samples):
    r = analyze_html(samples["sample_phishing_page.html"], "x.html")
    n = names(r)
    assert {"Password input field", "Meta refresh redirect", "Suspicious iframe", "Link text differs from destination"} <= n
    assert any(x.startswith("Suspicious JavaScript pattern") for x in n)


def test_email_report(samples):
    r = analyze_email(samples["sample_phishing_email.eml"], "x.eml")
    n = names(r)
    assert {"Possible brand impersonation", "Authentication header reports failure", "Look-alike sender domain"} <= n
    assert "Reply-To differs from sender" in n and "Urgency language" in n
    obs = r.details["authentication_header_observations"]
    assert {"mechanism": "spf", "result": "fail", "source_header": "Authentication-Results"} in obs
    assert level_rank(r.level) >= level_rank(MEDIUM)


def test_email_pasted_text_without_headers_makes_no_auth_claims():
    r = analyze_email("Dear customer, verify your account immediately at http://203.0.113.5/login", "pasted")
    assert "authentication_header_observations" not in r.details
    assert "Urgency language" in names(r)


def test_qr_roundtrip(samples):
    if "sample_qr_url.png" not in samples:
        pytest.skip("OpenCV build has no QR encoder")
    r = analyze_qr(samples["sample_qr_url.png"], "q.png")
    assert r.details["qr"]["decoded"] == QR_TEST_URL and r.details["qr"]["content_type"] == "URL"
    assert r.scan_type == "QR Code"


def test_qr_not_found():
    import cv2, numpy as np
    ok, buf = cv2.imencode(".png", np.full((200, 200, 3), 255, np.uint8))
    with pytest.raises(NoQRCodeFound):
        analyze_qr(buf.tobytes(), "blank.png")


def test_dispatcher_handles_all_formats(samples):
    for name, data in samples.items():
        res = analyze_upload(name, data)
        assert 0 <= res.score <= 100 and res.recommendations


@pytest.mark.parametrize("func,name", [(analyze_pdf, "a.pdf"), (analyze_docx, "a.docx"), (analyze_xlsx, "a.xlsx"),
                                       (analyze_qr, "a.png")])
def test_empty_and_wrong_signature_rejected(func, name):
    with pytest.raises(ValidationError):
        func(b"", name)
    with pytest.raises(ValidationError):
        func(b"this is not the right format at all", name)


def test_binary_content_rejected_as_html():
    with pytest.raises(ValidationError):
        analyze_html(b"\x00\x01\x02binary", "a.html")
    with pytest.raises(ValidationError):
        analyze_html(b"", "a.html")


def test_oversized_and_unsupported_rejected():
    with pytest.raises(ValidationError):
        analyze_html(b"a" * (MAX_UPLOAD_BYTES + 1), "big.html")
    with pytest.raises(ValidationError):
        analyze_upload("malware.exe", b"MZ....")


def test_corrupted_office_files_rejected():
    with pytest.raises(ValidationError):
        analyze_docx(b"PK\x03\x04 not really a zip", "bad.docx")
    with pytest.raises(ValidationError):
        analyze_xlsx(b"PK\x03\x04 not really a zip", "bad.xlsx")


def test_zip_bomb_limit():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", b"0" * (20 * 1024 * 1024))
        z.writestr("[Content_Types].xml", "<Types/>")
    with pytest.raises(ValidationError):
        analyze_docx(buf.getvalue(), "bomb.docx")


def test_docx_macro_and_remote_template_detected():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", '<Types><Override ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>')
        z.writestr("word/document.xml", "<w:document>Hello</w:document>")
        z.writestr("word/vbaProject.bin", b"fake")
        z.writestr("word/_rels/document.xml.rels",
                   '<Relationships><Relationship Id="r1" Type="http://x/attachedTemplate" Target="http://203.0.113.5/t.dotm" TargetMode="External"/></Relationships>')
    r = analyze_docx(buf.getvalue(), "m.docx")
    assert {"VBA macro project", "Remote template reference", "Macro-enabled content type"} <= names(r)
    assert level_rank(r.level) >= level_rank(MEDIUM)
