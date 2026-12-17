"""Plumbing test for the ML path. It trains on a tiny SYNTHETIC CSV only to prove that
train_model.py -> predictor -> hybrid analysis works end to end. It says nothing about model quality."""
import random

import pandas as pd
import pytest

import train_model
from analyzers.url_analyzer import analyze_url
from core import predictor


@pytest.fixture()
def trained(tmp_path):
    random.seed(1)
    rows = []
    for i in range(120):
        rows.append((f"https://www.site{i}.example.test/page/{i}", "legitimate"))
        rows.append((f"http://192.0.2.{i % 250}/login-verify/account{i}@x.test?id={i}", "phishing"))
    csv = tmp_path / "toy.csv"
    pd.DataFrame(rows, columns=["url", "label"]).to_csv(csv, index=False)
    meta = train_model.train(str(csv), out_dir=tmp_path / "m", positive=("phishing",), n_estimators=30)
    predictor.set_model_dir(tmp_path / "m")
    yield meta
    predictor.set_model_dir(None)


def test_hybrid_with_model(trained):
    assert trained["metrics"]["evaluated_on"].startswith("held-out")
    r = analyze_url("http://192.0.2.77/login-verify/account9@x.test", explain=True)
    assert r.ml["available"] and 0 <= r.ml["phishing_probability"] <= 1
    assert r.details["hybrid"] and r.details["rule_score"] != r.score or r.details["hybrid"]
    pytest.importorskip("shap")
    assert r.details["shap"] and len(r.details["shap"][0]) == 2


def test_tampered_model_is_rejected(trained, tmp_path):
    (tmp_path / "m" / "url_model.joblib").write_bytes(b"tampered")
    predictor.set_model_dir(tmp_path / "m")
    st = predictor.get_status()
    assert st["available"] is False and "integrity" in st["reason"].lower()


def test_bad_dataset_errors_cleanly(tmp_path):
    csv = tmp_path / "bad.csv"
    csv.write_text("url,label\nhttp://a.com,1\n")
    with pytest.raises(ValueError):
        train_model.train(str(csv), out_dir=tmp_path / "o")
    with pytest.raises(ValueError):
        train_model.train(str(csv), url_col="nope", out_dir=tmp_path / "o")
