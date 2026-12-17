"""Train the URL Random Forest from a REAL labelled dataset supplied by you.

Example:
    python train_model.py --csv data/urls.csv --url-col url --label-col label

The CSV needs one column with URLs and one with labels. Labels matching --positive
(default: 1, phishing, bad, malicious, yes, true) are treated as phishing; every other
label is treated as legitimate. All reported metrics are computed on a held-out test split
of YOUR data - nothing is invented. The model is saved in models/ together with a metadata
file containing the file hash that PhishLab AI verifies before loading it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

import joblib
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split

from core.feature_extractor import FEATURE_NAMES, extract_url_features
from core.predictor import DEFAULT_MODEL_DIR, META_FILE, MODEL_FILE

MIN_ROWS, MIN_PER_CLASS = 40, 10
DEFAULT_POSITIVE = ("1", "phishing", "bad", "malicious", "yes", "true")


def load_dataset(csv_path: str, url_col: str, label_col: str, positive: tuple[str, ...]) -> pd.DataFrame:
    df = pd.read_csv(csv_path, dtype=str, encoding="utf-8-sig", on_bad_lines="skip")
    for col in (url_col, label_col):
        if col not in df.columns:
            raise ValueError(f"Column '{col}' not found. Available columns: {list(df.columns)}")
    df = df[[url_col, label_col]].dropna()
    df[url_col] = df[url_col].str.strip()
    df = df[(df[url_col] != "") & (~df[url_col].str.contains(r"\s"))].drop_duplicates(subset=url_col)
    pos = {p.lower() for p in positive}
    df["y"] = df[label_col].str.strip().str.lower().isin(pos).astype(int)
    counts = df["y"].value_counts()
    if len(df) < MIN_ROWS or counts.get(0, 0) < MIN_PER_CLASS or counts.get(1, 0) < MIN_PER_CLASS:
        raise ValueError(f"Not enough data: need >= {MIN_ROWS} rows and >= {MIN_PER_CLASS} per class; got {counts.to_dict()}.")
    return df.rename(columns={url_col: "url"})[["url", "y"]]


def train(csv_path: str, url_col: str = "url", label_col: str = "label", positive: tuple[str, ...] = DEFAULT_POSITIVE,
          out_dir: str | Path | None = None, test_size: float = 0.2, n_estimators: int = 300, seed: int = 42) -> dict:
    out = Path(out_dir) if out_dir else DEFAULT_MODEL_DIR
    out.mkdir(parents=True, exist_ok=True)
    df = load_dataset(csv_path, url_col, label_col, positive)
    X = pd.DataFrame([extract_url_features(u) for u in df["url"]], columns=FEATURE_NAMES)
    y = df["y"].values
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=test_size, stratify=y, random_state=seed)
    clf = RandomForestClassifier(n_estimators=n_estimators, class_weight="balanced", random_state=seed, n_jobs=-1)
    clf.fit(Xtr, ytr)
    pred = clf.predict(Xte)
    proba = clf.predict_proba(Xte)[:, list(clf.classes_).index(1)]
    metrics = {
        "accuracy": round(float(accuracy_score(yte, pred)), 4),
        "precision": round(float(precision_score(yte, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(yte, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(yte, pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(yte, proba)), 4),
        "confusion_matrix [[TN, FP], [FN, TP]]": confusion_matrix(yte, pred).tolist(),
        "evaluated_on": f"held-out {int(test_size * 100)}% test split of the supplied dataset",
    }
    model_path = out / MODEL_FILE
    joblib.dump(clf, model_path)
    meta = {
        "trained_at": datetime.now().isoformat(timespec="seconds"), "dataset_file": Path(csv_path).name,
        "n_rows": int(len(df)), "n_train": int(len(Xtr)), "n_test": int(len(Xte)),
        "class_counts": {"legitimate": int((y == 0).sum()), "phishing": int((y == 1).sum())},
        "feature_names": FEATURE_NAMES, "phishing_class": 1, "metrics": metrics,
        "feature_importances": {n: round(float(v), 4) for n, v in zip(FEATURE_NAMES, clf.feature_importances_)},
        "sklearn_version": sklearn.__version__, "sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
    }
    (out / META_FILE).write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def main() -> int:
    ap = argparse.ArgumentParser(description="Train the PhishLab AI URL classifier from a labelled CSV.")
    ap.add_argument("--csv", required=True, help="Path to the labelled CSV file")
    ap.add_argument("--url-col", default="url")
    ap.add_argument("--label-col", default="label")
    ap.add_argument("--positive", default=",".join(DEFAULT_POSITIVE), help="Comma-separated label values meaning phishing")
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("--test-size", type=float, default=0.2)
    ap.add_argument("--trees", type=int, default=300)
    a = ap.parse_args()
    try:
        meta = train(a.csv, a.url_col, a.label_col, tuple(x.strip() for x in a.positive.split(",")), a.out_dir, a.test_size, a.trees)
    except (ValueError, OSError, pd.errors.ParserError) as exc:
        print(f"Training failed: {exc}", file=sys.stderr)
        return 1
    print(f"Model trained on {meta['n_train']} URLs, evaluated on {meta['n_test']} held-out URLs.")
    for k, v in meta["metrics"].items():
        print(f"  {k}: {v}")
    print(f"Saved to {a.out_dir or DEFAULT_MODEL_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
