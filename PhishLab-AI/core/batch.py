"""CSV parsing for batch URL analysis."""
from __future__ import annotations

import io

import pandas as pd

from .utils import ValidationError

URL_COLUMN_NAMES = ("url", "urls", "link", "links", "address", "website")


def read_batch_csv(data: bytes) -> list[str]:
    """Extract URLs from a CSV with a 'url' column, a single column, or no header."""
    try:
        df = pd.read_csv(io.BytesIO(data), dtype=str, encoding="utf-8-sig", on_bad_lines="skip")
    except pd.errors.EmptyDataError as exc:
        raise ValidationError("The CSV file is empty.") from exc
    except (pd.errors.ParserError, UnicodeDecodeError) as exc:
        raise ValidationError("The CSV could not be parsed. Use UTF-8 text with comma-separated values.") from exc
    if df.shape[1] == 0:
        raise ValidationError("The CSV has no columns.")
    col = next((c for c in df.columns if str(c).strip().lower() in URL_COLUMN_NAMES), None)
    if col is None and df.shape[1] == 1:
        col = df.columns[0]
        first = str(col).strip()
        if "." in first and ("/" in first or "://" in first):  # headerless: first URL was read as the header
            df = pd.read_csv(io.BytesIO(data), dtype=str, encoding="utf-8-sig", header=None, on_bad_lines="skip")
            col = df.columns[0]
    if col is None:
        raise ValidationError("Could not find a URL column. Name the column 'url' or upload a single-column CSV.")
    urls = [u.strip() for u in df[col].dropna().astype(str) if u.strip()]
    if not urls:
        raise ValidationError("The CSV contains no URLs.")
    return urls
