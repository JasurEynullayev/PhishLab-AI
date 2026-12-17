import pytest

from core import risk_engine as re_


@pytest.fixture(autouse=True)
def _reset():
    re_.reset_thresholds()
    yield
    re_.reset_thresholds()


def test_default_classification_boundaries():
    assert re_.classify_score(0) == re_.LOW
    assert re_.classify_score(24) == re_.LOW
    assert re_.classify_score(25) == re_.MEDIUM
    assert re_.classify_score(49) == re_.MEDIUM
    assert re_.classify_score(50) == re_.HIGH
    assert re_.classify_score(74) == re_.HIGH
    assert re_.classify_score(75) == re_.CRITICAL
    assert re_.classify_score(100) == re_.CRITICAL


def test_thresholds_are_configurable_and_validated():
    re_.set_thresholds(10, 20, 30)
    assert re_.classify_score(15) == re_.MEDIUM
    assert re_.classify_score(30) == re_.CRITICAL
    with pytest.raises(ValueError):
        re_.set_thresholds(50, 40, 90)
    with pytest.raises(ValueError):
        re_.set_thresholds(0, 40, 90)


def test_combine_weights_diminishing_and_bounded():
    assert re_.combine_weights([]) == 0
    assert re_.combine_weights([20]) == 20
    assert re_.combine_weights([20, 20]) == 36  # 100 * (1 - 0.8 * 0.8)
    assert re_.combine_weights([60] * 20) <= 100


def test_single_indicator_never_critical():
    ind = re_.make_indicator("x", "d", weight=100)
    res = re_.build_result("t", "URL", [ind])
    assert res.score == re_.MAX_SINGLE_WEIGHT
    assert res.level != re_.CRITICAL


def test_result_has_required_fields_and_cautious_language():
    inds = [re_.make_indicator("a", "desc", 40, action="Do X"), re_.make_indicator("b", "desc", 40)]
    res = re_.build_result("t", "PDF", inds)
    assert res.level == re_.HIGH and 50 <= res.score <= 74
    assert res.indicators[0].weight >= res.indicators[1].weight
    assert "Do X" in res.recommendations and len(res.recommendations) >= 2
    assert "malicious" not in re_.VERDICTS[re_.LOW].lower()
    empty = re_.build_result("t", "PDF", [])
    assert empty.verdict == "No significant indicators detected" and empty.score == 0


def test_severity_mapping():
    assert re_.make_indicator("a", "d", 0).severity == "info"
    assert re_.make_indicator("a", "d", 5).severity == "low"
    assert re_.make_indicator("a", "d", 15).severity == "medium"
    assert re_.make_indicator("a", "d", 25).severity == "high"
