"""Analyzer package: one module per supported format plus a dispatcher."""
import os

from core.utils import ValidationError

from .docx_analyzer import analyze_docx
from .email_analyzer import analyze_email
from .html_analyzer import analyze_html
from .pdf_analyzer import analyze_pdf
from .qr_analyzer import NoQRCodeFound, analyze_qr
from .url_analyzer import analyze_url
from .xlsx_analyzer import analyze_xlsx

SUPPORTED_EXTENSIONS = [".pdf", ".docx", ".xlsx", ".html", ".htm", ".eml", ".txt", ".png", ".jpg", ".jpeg"]


def analyze_upload(filename: str, data: bytes):
    """Route an uploaded file to the right analyzer based on its (validated) extension."""
    ext = os.path.splitext(filename.lower())[1]
    if ext == ".pdf":
        return analyze_pdf(data, filename)
    if ext == ".docx":
        return analyze_docx(data, filename)
    if ext == ".xlsx":
        return analyze_xlsx(data, filename)
    if ext in (".html", ".htm"):
        return analyze_html(data, filename)
    if ext in (".png", ".jpg", ".jpeg"):
        return analyze_qr(data, filename)
    if ext in (".eml", ".txt"):
        from core.utils import validate_upload
        validate_upload(filename, data, {".eml", ".txt"})
        return analyze_email(data, filename)
    raise ValidationError(f"Unsupported file type '{ext or 'unknown'}'. Supported: {', '.join(SUPPORTED_EXTENSIONS)}.")
