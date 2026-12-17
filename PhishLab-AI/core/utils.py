"""Shared helpers: upload validation, safe ZIP handling and URL extraction."""
from __future__ import annotations

import io
import os
import re
import zipfile

MAX_UPLOAD_BYTES = 15 * 1024 * 1024
MAX_ZIP_ENTRIES = 2000
MAX_ZIP_UNCOMPRESSED = 150 * 1024 * 1024
MAX_ZIP_RATIO = 200
MAX_MEMBER_READ = 30 * 1024 * 1024


class ValidationError(Exception):
    """Raised for unsupported, empty, oversized, corrupted or unsafe input."""


SIGNATURES = {
    ".pdf": [b"%PDF"],
    ".docx": [b"PK\x03\x04"],
    ".xlsx": [b"PK\x03\x04"],
    ".png": [b"\x89PNG\r\n\x1a\n"],
    ".jpg": [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"],
}
TEXT_EXTS = {".html", ".htm", ".eml", ".txt", ".csv"}


def validate_upload(filename: str, data: bytes, allowed: set[str]) -> str:
    """Validate extension, size and magic bytes. Returns the lower-case extension."""
    ext = os.path.splitext((filename or "").lower())[1]
    if ext not in allowed:
        raise ValidationError(f"Unsupported file type '{ext or 'unknown'}'. Allowed: {', '.join(sorted(allowed))}.")
    if not data:
        raise ValidationError("The file is empty.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValidationError(f"The file exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB size limit.")
    if ext in SIGNATURES:
        head = data[:1024] if ext == ".pdf" else data[:16]
        if not any(sig in head if ext == ".pdf" else head.startswith(sig) for sig in SIGNATURES[ext]):
            raise ValidationError(f"The file content does not match the '{ext}' format (invalid file signature).")
    elif ext in TEXT_EXTS and b"\x00" in data[:4096]:
        raise ValidationError("The file looks binary, not text.")
    return ext


def open_zip_safely(data: bytes) -> zipfile.ZipFile:
    """Open an Office (ZIP) container after applying anti zip-bomb limits."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValidationError("The Office file is corrupted or not a valid ZIP container.") from exc
    infos = zf.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        raise ValidationError("The archive contains too many entries (possible zip bomb).")
    if sum(i.file_size for i in infos) > MAX_ZIP_UNCOMPRESSED:
        raise ValidationError("The archive expands to an excessive size (possible zip bomb).")
    for i in infos:
        if i.file_size > 1_000_000 and i.compress_size and i.file_size / i.compress_size > MAX_ZIP_RATIO:
            raise ValidationError("The archive has an abnormal compression ratio (possible zip bomb).")
        if i.filename.startswith(("/", "\\")) or ".." in i.filename.split("/"):
            raise ValidationError("The archive contains unsafe file paths.")
    return zf


def read_member(zf: zipfile.ZipFile, name: str, limit: int = MAX_MEMBER_READ) -> bytes:
    with zf.open(name) as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValidationError(f"Archive member '{name}' is too large to inspect safely.")
    return data


_URL_RE = re.compile(r"""(?i)\b((?:https?://|ftp://|www\.)[^\s<>"'`\\^{}|]+)""")


def extract_urls(text: str, limit: int = 300) -> list[str]:
    """Extract unique URLs from text, preserving order."""
    seen: list[str] = []
    for m in _URL_RE.finditer(text or ""):
        u = m.group(1).rstrip(".,;:!?)]'\"")
        if len(u) > 4 and u not in seen:
            seen.append(u)
        if len(seen) >= limit:
            break
    return seen
