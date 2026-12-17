"""History records and report exports (CSV / JSON)."""
from __future__ import annotations

import io
import json
from datetime import datetime
from typing import Any

import pandas as pd

DISCLAIMER = ("PhishLab AI performs static analysis for educational purposes. It is not a certified antivirus "
              "or enterprise malware sandbox. Results are indicators, not proof of malicious intent.")


def sanitize_csv_cell(value: Any) -> Any:
    """Neutralise spreadsheet formula injection in exported CSV files."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def history_to_dataframe(history: list[dict]) -> pd.DataFrame:
    cols = ["scan_id", "target", "scan_type", "verdict", "risk_score", "risk_level", "timestamp", "indicators"]
    rows = [{**{k: r.get(k, "") for k in cols[:-1]},
             "indicators": "; ".join(i["name"] for i in r.get("indicators", []) if i.get("weight", 0) > 0)}
            for r in history]
    return pd.DataFrame(rows, columns=cols)


def dataframe_to_csv(df: pd.DataFrame) -> bytes:
    safe = df.copy()
    for c in safe.columns:
        if not pd.api.types.is_numeric_dtype(safe[c]):
            safe[c] = safe[c].map(sanitize_csv_cell)
    buf = io.StringIO()
    safe.to_csv(buf, index=False)
    return buf.getvalue().encode("utf-8-sig")


def history_to_csv(history: list[dict]) -> bytes:
    return dataframe_to_csv(history_to_dataframe(history))


def history_to_json(history: list[dict]) -> bytes:
    payload = {"generated_at": datetime.now().isoformat(timespec="seconds"), "disclaimer": DISCLAIMER,
               "total_scans": len(history), "scans": history}
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str).encode("utf-8")


def result_to_json(result: dict) -> bytes:
    payload = {"generated_at": datetime.now().isoformat(timespec="seconds"), "disclaimer": DISCLAIMER, "result": result}
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str).encode("utf-8")
