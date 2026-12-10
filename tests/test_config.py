import pytest

from ct_monitor.config import ConfigError, load_config


def _load(tmp_path, text):
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return load_config(path)


BRAND = "watchlist:\n  - {name: PayPal, domains: [paypal.com]}\n"


def test_example_config_loads():
    cfg = load_config("config.example.yaml")
    assert {b.name for b in cfg.brands} == {"PayPal", "Microsoft", "Coinbase"}


@pytest.mark.parametrize("text, message", [
    ("watchlist: [paypal.com]\n", "must be a mapping"),
    ("watchlist:\n  - {name: P, domains: paypal.com}\n", "'domains' must be a list"),
    (BRAND + "matching:\n  ignore_patterns: ['(unclosed']\n", "bad regex"),
    (BRAND + "matching:\n  min_score: high\n", "matching.min_score"),
    (BRAND + "http:\n  timeout: soon\n", "http.timeout"),
    (BRAND + "alerts:\n  stdout: 'no'\n", "alerts.stdout"),
])
def test_bad_config_raises_config_error(tmp_path, text, message):
    with pytest.raises(ConfigError, match=message):
        _load(tmp_path, text)


def test_int_is_accepted_for_float_fields(tmp_path):
    cfg = _load(tmp_path, BRAND + "http:\n  timeout: 30\n  min_request_interval: 2\n")
    assert cfg.http.timeout == 30 and cfg.http.min_request_interval == 2
