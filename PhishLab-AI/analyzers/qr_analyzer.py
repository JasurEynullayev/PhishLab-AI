"""QR code analysis with OpenCV. Decoded URLs are analysed as text and never visited."""
from __future__ import annotations

import io
import re

import cv2
import numpy as np
from PIL import Image

from core.patterns import text_indicators
from core.risk_engine import AnalysisResult, build_result, make_indicator
from core.utils import ValidationError, extract_urls, validate_upload
from .url_analyzer import analyze_url, summarize_urls

MAX_PIXELS = 40_000_000


class NoQRCodeFound(ValidationError):
    """No QR code could be detected in the image."""


def _load_bgr(data: bytes) -> np.ndarray:
    try:
        Image.open(io.BytesIO(data)).verify()
        img = Image.open(io.BytesIO(data))
        if img.width * img.height > MAX_PIXELS:
            raise ValidationError("The image resolution is too large to process safely.")
        return np.array(img.convert("RGB"))[:, :, ::-1].copy()
    except ValidationError:
        raise
    except Exception as exc:
        raise ValidationError("The image is corrupted or could not be read.") from exc


def _variants(img: np.ndarray):
    yield img
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    yield gray
    yield cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
    yield cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 10)
    yield cv2.bitwise_not(gray)
    yield cv2.copyMakeBorder(gray, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)


def decode_qr(img: np.ndarray) -> tuple[list[str], list[list[list[float]]]]:
    """Return decoded strings and their corner points (in original image coordinates when possible)."""
    det = cv2.QRCodeDetector()
    for v in _variants(img):
        scale = v.shape[1] / img.shape[1]
        try:
            ok, infos, pts, _ = det.detectAndDecodeMulti(v)
            if ok and any(infos):
                out = [(s, p) for s, p in zip(infos, pts if pts is not None else []) if s]
                return [s for s, _ in out], [(np.asarray(p) / scale).tolist() for _, p in out]
        except cv2.error:
            pass
        try:
            s, p, _ = det.detectAndDecode(v)
            if s:
                return [s], [(np.asarray(p).reshape(-1, 2) / scale).tolist()] if p is not None else [[]]
        except cv2.error:
            pass
    return [], []


def draw_overlay(data: bytes, points: list) -> bytes:
    """Return a PNG of the image with detected QR outlines drawn (for display only)."""
    img = _load_bgr(data)
    for pts in points:
        if pts:
            cv2.polylines(img, [np.asarray(pts, dtype=np.int32).reshape(-1, 1, 2)], True, (212, 189, 34), max(2, img.shape[1] // 200))
    buf = io.BytesIO()
    Image.fromarray(img[:, :, ::-1]).save(buf, format="PNG")
    return buf.getvalue()


def classify_payload(text: str) -> str:
    low = text.strip().lower()
    if re.match(r"^(https?://|ftp://|www\.)", low):
        return "URL"
    for prefix, label in (("mailto:", "Email address"), ("tel:", "Phone number"), ("sms:", "SMS"), ("smsto:", "SMS"),
                          ("wifi:", "Wi-Fi configuration"), ("begin:vcard", "Contact card (vCard)"), ("geo:", "Geolocation"),
                          ("bitcoin:", "Crypto payment"), ("ethereum:", "Crypto payment")):
        if low.startswith(prefix):
            return label
    if re.match(r"^[a-z][a-z0-9+.\-]*:", low):
        return "Other URI scheme"
    return "Plain text"


def analyze_qr(data: bytes, filename: str = "qr.png") -> AnalysisResult:
    validate_upload(filename, data, {".png", ".jpg", ".jpeg"})
    img = _load_bgr(data)
    decoded, points = decode_qr(img)
    if not decoded:
        raise NoQRCodeFound("No QR code was detected. Use a sharper, well-lit image where the full code is visible.")
    content = decoded[0].strip()
    ctype = classify_payload(content)
    qr_info = {"content_type": ctype, "decoded": content[:2000], "codes_found": len(decoded), "points": points}
    note = make_indicator("Content delivered through a QR code", "QR codes hide the address from the reader, which lets attackers bypass visual link checks ('quishing'). Preview the destination before opening.",
                          0, category="qr", action="Preview the decoded address and never scan QR codes from unsolicited messages.")

    if ctype == "URL":
        res = analyze_url(content, scan_type="QR Code", explain=True, target=filename)
        res.indicators.insert(0, note)
        res.details["qr"] = qr_info
        return res

    inds = [note]
    if ctype in ("SMS", "Phone number"):
        inds.append(make_indicator("Phone or SMS action", "The code can prefill a call or text message, which can be used for smishing or premium-rate fraud.", 10, evidence=content[:120], category="qr"))
    if ctype == "Wi-Fi configuration":
        inds.append(make_indicator("Wi-Fi configuration", "Scanning would connect the device to a network chosen by the code's author.", 8, evidence=re.sub(r"P:[^;]*", "P:***", content)[:120], category="qr"))
    if ctype == "Crypto payment":
        inds.append(make_indicator("Cryptocurrency payment request", "Crypto payments are irreversible; verify the recipient independently.", 15, evidence=content[:120], category="qr"))
    if ctype == "Other URI scheme":
        w = 30 if content.lower().startswith(("javascript:", "data:")) else 8
        inds.append(make_indicator("Non-web URI scheme", "The code uses a custom or script-capable URI scheme.", w, evidence=content[:120], category="qr"))
    inner = extract_urls(content)
    url_inds, rows = summarize_urls(inner, "QR content")
    inds += url_inds + text_indicators(content)
    return build_result(filename, "QR Code", inds, details={"qr": qr_info, "urls": rows})
