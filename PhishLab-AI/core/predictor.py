"""Optional ML layer: loads a user-trained Random Forest and exposes predictions/SHAP.

Safety notes
------------
* Models are only loaded from the project's ``models/`` directory.
* ``joblib`` uses pickle. To avoid loading a file that was swapped or corrupted,
  the SHA-256 of the model file must match the value stored in the sidecar
  ``url_model.meta.json`` written by ``train_model.py``. Only use models you trained yourself.
* No prediction or metric is ever fabricated: if there is no valid model, ``None`` is returned.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from .feature_extractor import FEATURE_NAMES

DEFAULT_MODEL_DIR = Path(__file__).resolve().parent.parent / "models"
MODEL_FILE = "url_model.joblib"
META_FILE = "url_model.meta.json"

# Documented hybrid weighting: final = RULE_WEIGHT * rule_score + ML_WEIGHT * (phishing_probability * 100)
RULE_WEIGHT, ML_WEIGHT = 0.6, 0.4

_model_dir: Path = DEFAULT_MODEL_DIR
_cache: dict[str, Any] = {"key": None, "value": None}


def set_model_dir(path: str | Path | None) -> None:
    global _model_dir
    _model_dir = Path(path) if path else DEFAULT_MODEL_DIR
    _cache["key"] = None


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _load() -> dict[str, Any]:
    model_path, meta_path = _model_dir / MODEL_FILE, _model_dir / META_FILE
    if not model_path.exists():
        return {"available": False, "reason": "No trained model found. Run train_model.py to create one."}
    if not meta_path.exists():
        return {"available": False, "reason": "Model metadata file is missing; model not loaded."}
    key = (str(model_path), model_path.stat().st_mtime_ns, meta_path.stat().st_mtime_ns)
    if _cache["key"] == key:
        return _cache["value"]
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if meta.get("sha256") != _sha256(model_path):
            value = {"available": False, "reason": "Model integrity check failed (hash mismatch); model not loaded."}
        elif meta.get("feature_names") != FEATURE_NAMES:
            value = {"available": False, "reason": "Model was trained with a different feature set; retrain it."}
        else:
            import joblib
            from sklearn.ensemble import RandomForestClassifier
            model = joblib.load(model_path)
            if not isinstance(model, RandomForestClassifier):
                value = {"available": False, "reason": "Unexpected model type; model not loaded."}
            else:
                value = {"available": True, "model": model, "meta": meta,
                         "phish_index": list(model.classes_).index(1), "explainer": None}
    except Exception as exc:  # corrupted file, version mismatch, ...
        value = {"available": False, "reason": f"Model could not be loaded: {type(exc).__name__}."}
    _cache.update(key=key, value=value)
    return value


def get_status() -> dict[str, Any]:
    st = _load()
    out = {"available": st["available"], "reason": st.get("reason", "")}
    if st["available"]:
        out["metrics"] = st["meta"].get("metrics", {})
        out["trained_at"] = st["meta"].get("trained_at")
        out["n_rows"] = st["meta"].get("n_rows")
    return out


def predict_url(features: dict[str, float]) -> dict[str, Any] | None:
    st = _load()
    if not st["available"]:
        return None
    X = pd.DataFrame([features], columns=FEATURE_NAMES)
    proba = float(st["model"].predict_proba(X)[0][st["phish_index"]])
    return {"label": "phishing" if proba >= 0.5 else "legitimate", "phishing_probability": round(proba, 4)}


def explain_url(features: dict[str, float]) -> list[tuple[str, float]] | None:
    """SHAP contributions toward the 'phishing' class, or None if SHAP/model is unavailable."""
    st = _load()
    if not st["available"]:
        return None
    try:
        import shap
        if st["explainer"] is None:
            st["explainer"] = shap.TreeExplainer(st["model"])
        X = pd.DataFrame([features], columns=FEATURE_NAMES)
        sv = st["explainer"].shap_values(X)
        idx = st["phish_index"]
        if isinstance(sv, list):
            vals = np.asarray(sv[idx])[0]
        else:
            arr = np.asarray(sv)
            vals = arr[0, :, idx] if arr.ndim == 3 else arr[0]
        pairs = [(n, float(v)) for n, v in zip(FEATURE_NAMES, vals)]
        return sorted(pairs, key=lambda x: abs(x[1]), reverse=True)
    except Exception:
        return None


def blend(rule_score: int, phishing_probability: float) -> int:
    return int(round(RULE_WEIGHT * rule_score + ML_WEIGHT * phishing_probability * 100))
