import pytest

from analyzers.url_analyzer import analyze_url, summarize_urls
from core import predictor
from core.feature_extractor import FEATURE_NAMES, extract_url_features, is_ip_host, shannon_entropy, split_host
from core.risk_engine import HIGH, LOW, level_rank


@pytest.fixture(autouse=True)
def _no_model(tmp_path):
    predictor.set_model_dir(tmp_path)  # empty dir => rule-based mode
    yield
    predictor.set_model_dir(None)


def names(res):
    return {i.name for i in res.indicators}


def test_benign_url_is_low_and_works_without_model():
    r = analyze_url("https://www.wikipedia.org/wiki/Python")
    assert r.level == LOW and r.score < 25
    assert r.ml["available"] is False and r.details["hybrid"] is False


def test_suspicious_url_triggers_expected_rules():
    r = analyze_url("http://paypal.com.account-verify.example.test@203.0.113.7/login?verify=1")
    n = names(r)
    assert {"IP address used as host", "'@' symbol in URL", "Unencrypted HTTP", "Suspicious keywords"} <= n
    assert level_rank(r.level) >= level_rank(HIGH)


def test_punycode_shortener_lookalike():
    assert "Punycode (IDN) domain" in names(analyze_url("https://xn--pypal-4ve.example.test/"))
    assert "URL shortener" in names(analyze_url("https://bit.ly/3abc"))
    assert "Look-alike brand domain" in names(analyze_url("https://paypa1.com/"))
    assert "Brand name in unrelated domain" in names(analyze_url("https://paypal-secure-login.com/"))
    assert "Brand name in unrelated domain" not in names(analyze_url("https://www.paypal.com/signin"))


@pytest.mark.parametrize("bad", ["", "   ", "http://", "has space.com", "a" * 5000])
def test_invalid_input_raises(bad):
    with pytest.raises(ValueError):
        analyze_url(bad)


def test_feature_vector_shape_and_values():
    f = extract_url_features("http://192.168.0.1:8080/a/b/login?x=1&y=2")
    assert list(f) == FEATURE_NAMES
    assert f["has_ip_address"] == 1 and f["is_https"] == 0 and f["num_query_params"] == 2
    assert f["has_nonstandard_port"] == 1 and f["path_depth"] == 3 and f["num_suspicious_keywords"] == 1


def test_helpers():
    assert is_ip_host("10.0.0.1") and not is_ip_host("example.com")
    assert split_host("a.b.example.co.uk") == (2, "example.co.uk", "uk")
    assert shannon_entropy("aaaa") == 0 and shannon_entropy("abcd") == 2


def test_summarize_urls_flags_high_risk():
    inds, rows = summarize_urls(["http://203.0.113.7/login@x", "https://www.wikipedia.org/"], "test")
    assert len(rows) == 2 and any(i.name.endswith("URLs embedded") for i in inds)
