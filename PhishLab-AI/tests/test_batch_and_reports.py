import json

import pytest

from core.batch import read_batch_csv
from core.report_generator import dataframe_to_csv, history_to_csv, history_to_json, sanitize_csv_cell
from core.utils import ValidationError


def test_batch_csv_variants():
    assert read_batch_csv(b"url,label\nhttp://a.com,1\nhttp://b.com,0\n") == ["http://a.com", "http://b.com"]
    assert read_batch_csv(b"links\nhttp://a.com\n") == ["http://a.com"]
    assert read_batch_csv(b"http://a.com/x\nhttp://b.com/y\n") == ["http://a.com/x", "http://b.com/y"]


@pytest.mark.parametrize("bad", [b"", b"a,b\n1,2\n", b"url\n\n"])
def test_batch_csv_errors(bad):
    with pytest.raises(ValidationError):
        read_batch_csv(bad)


def test_csv_injection_is_neutralised():
    assert sanitize_csv_cell("=HYPERLINK(\"x\")") == "'=HYPERLINK(\"x\")"
    assert sanitize_csv_cell("normal") == "normal"
    import pandas as pd
    out = dataframe_to_csv(pd.DataFrame({"URL": ["=cmd|' /C calc'!A0"]})).decode("utf-8-sig")
    assert "'=cmd" in out


def test_history_exports():
    rec = [{"scan_id": "PL-1", "target": "x", "scan_type": "URL", "verdict": "v", "risk_score": 10, "risk_level": "LOW RISK",
            "timestamp": "2026-01-01 00:00:00", "indicators": [{"name": "a", "weight": 5}, {"name": "info", "weight": 0}]}]
    assert b"PL-1" in history_to_csv(rec) and b"; " not in history_to_csv(rec)
    payload = json.loads(history_to_json(rec))
    assert payload["total_scans"] == 1 and "not a certified antivirus" in payload["disclaimer"]
