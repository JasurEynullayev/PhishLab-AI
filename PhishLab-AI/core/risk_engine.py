"""Unified risk engine.

Every analyzer produces a list of ``Indicator`` objects. This module turns
them into one 0-100 score, a risk level and recommended actions.

Scoring model
-------------
Each indicator carries a weight (0-100). Weights are combined with
diminishing returns::

    score = 100 * (1 - prod(1 - w_i / 100))

so several weak signals add up, but the score can never exceed 100.
A single indicator is capped at ``MAX_SINGLE_WEIGHT`` (60), which means one
suspicious signal alone can never produce a CRITICAL result.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

LOW, MEDIUM, HIGH, CRITICAL = "LOW RISK", "MEDIUM RISK", "HIGH RISK", "CRITICAL RISK"
LEVEL_ORDER = [LOW, MEDIUM, HIGH, CRITICAL]

DEFAULT_THRESHOLDS = {"medium": 25, "high": 50, "critical": 75}
_thresholds = dict(DEFAULT_THRESHOLDS)

MAX_SINGLE_WEIGHT = 60

VERDICTS = {
    LOW: "No significant indicators detected",
    MEDIUM: "Suspicious indicators detected",
    HIGH: "Multiple suspicious indicators detected",
    CRITICAL: "Potentially malicious",
}

GENERAL_ACTIONS = {
    LOW: "No significant indicators were found, but static analysis cannot prove safety. Keep software updated and stay cautious.",
    MEDIUM: "Do not click links, enable macros or enter credentials until the source is verified through a separate, trusted channel.",
    HIGH: "Do not open the item. Verify the sender through an independent channel and report it to your IT/security contact.",
    CRITICAL: "Treat as potentially malicious: do not open, click or enter credentials. Isolate and report it. If it was already opened, change passwords and run a full device scan.",
}


# --------------------------------------------------------------------------- #
# Thresholds
# --------------------------------------------------------------------------- #
def get_thresholds() -> dict[str, int]:
    return dict(_thresholds)


def set_thresholds(medium: int, high: int, critical: int) -> None:
    """Configure the lower bound of each level. Must satisfy 0 < m < h < c <= 100."""
    if not (0 < medium < high < critical <= 100):
        raise ValueError("Thresholds must satisfy 0 < medium < high < critical <= 100.")
    _thresholds.update(medium=int(medium), high=int(high), critical=int(critical))


def reset_thresholds() -> None:
    _thresholds.update(DEFAULT_THRESHOLDS)


def classify_score(score: float) -> str:
    t = _thresholds
    if score >= t["critical"]:
        return CRITICAL
    if score >= t["high"]:
        return HIGH
    if score >= t["medium"]:
        return MEDIUM
    return LOW


def level_rank(level: str) -> int:
    return LEVEL_ORDER.index(level) if level in LEVEL_ORDER else -1


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass
class Indicator:
    name: str
    description: str
    weight: int = 0
    severity: str = "info"  # info | low | medium | high
    category: str = "general"
    evidence: str = ""
    action: str = ""


@dataclass
class AnalysisResult:
    target: str
    scan_type: str
    score: int = 0
    level: str = LOW
    verdict: str = VERDICTS[LOW]
    indicators: list[Indicator] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    ml: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def make_indicator(name: str, description: str, weight: int = 0, evidence: str = "",
                   action: str = "", category: str = "general") -> Indicator:
    if weight <= 0:
        sev = "info"
    elif weight < 10:
        sev = "low"
    elif weight < 20:
        sev = "medium"
    else:
        sev = "high"
    return Indicator(name=name, description=description, weight=max(0, int(weight)),
                     severity=sev, category=category, evidence=str(evidence)[:600], action=action)


def combine_weights(weights: Iterable[int]) -> int:
    remaining = 1.0
    for w in weights:
        w = max(0, min(int(w), MAX_SINGLE_WEIGHT))
        remaining *= 1 - w / 100
    return int(round(100 * (1 - remaining)))


def build_result(target: str, scan_type: str, indicators: list[Indicator],
                 details: dict[str, Any] | None = None, ml: dict[str, Any] | None = None,
                 score_override: int | None = None) -> AnalysisResult:
    """Create the final result: score, level, verdict, sorted indicators, actions."""
    inds = sorted(indicators, key=lambda i: i.weight, reverse=True)
    score = combine_weights(i.weight for i in inds) if score_override is None \
        else max(0, min(100, int(score_override)))
    level = classify_score(score)
    actions: list[str] = []
    for i in inds:
        if i.action and i.action not in actions:
            actions.append(i.action)
    actions.append(GENERAL_ACTIONS[level])
    return AnalysisResult(target=target, scan_type=scan_type, score=score, level=level,
                          verdict=VERDICTS[level], indicators=inds, recommendations=actions,
                          details=details or {}, ml=ml)
