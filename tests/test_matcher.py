import pytest

from ct_monitor.matcher import (
    Brand, Matcher, MatcherSettings, classify_typo, damerau_levenshtein, defang, normalize, to_unicode,
)


@pytest.fixture(scope="module")
def matcher() -> Matcher:
    return Matcher([
        Brand("PayPal", ["paypal.com"], allow=["paypalobjects.com"]),
        Brand("Microsoft", ["microsoft.com"], keywords=["office365"], allow=["microsoftonline.com"]),
    ])


def techniques(matcher: Matcher, domain: str) -> set[str]:
    return {m.technique for m in matcher.match(domain)}


@pytest.mark.parametrize("domain", [
    "paypal.com", "www.paypal.com", "*.paypal.com", "cdn.paypalobjects.com",
    "login.microsoftonline.com", "example.org", "github.com", "localhost",
])
def test_legitimate_and_unrelated_domains_are_not_flagged(matcher, domain):
    assert matcher.match(domain) == []


@pytest.mark.parametrize("domain, technique", [
    ("paypa1.com", "homoglyph"),               # digit for letter
    ("rnicrosoft.com", "homoglyph"),           # 'rn' reads as 'm'
    ("xn--pypal-4ve.com", "homoglyph"),        # Cyrillic 'а' (IDN)
    ("pаypal.com", "homoglyph"),          # same, given as Unicode
    ("paypal.co", "tld_swap"),
    ("paypall.com", "typo"),
    ("pyapal.com", "typo"),
    ("microsfot.com", "typo"),
    ("paypal-login.com", "combosquat"),
    ("micros0ft-support.net", "combosquat"),
    ("office365-signin.top", "combosquat"),
    ("paypal.com.verify-account.xyz", "subdomain_spoof"),
    ("paypal.secure-billing.info", "subdomain_spoof"),
])
def test_lookalikes_are_flagged(matcher, domain, technique):
    assert technique in techniques(matcher, domain)


def test_idn_one_edit_lookalike_scores_as_homoglyph(matcher):
    # 'pa' + Cyrillic 'а' + 'ypal': the punycode label is far from 'paypal' in ASCII,
    # so this used to fall through to a 70-point combosquat.
    hits = matcher.match("xn--paypal-4nf.com")
    best = max(hits, key=lambda m: m.score)
    assert best.technique == "homoglyph" and best.score == 85
    assert "IDN/punycode" in best.detail


def test_multi_hyphen_brand_is_still_one_edit():
    m = Matcher([Brand("Coinbase", ["coinbase.com"])])
    assert [x.technique for x in m.match("c-o-i-n-base.com")] == ["typo"]


def test_brand_domain_in_subdomain_scores_higher_than_keyword():
    m = Matcher([Brand("PayPal", ["paypal.com"])])
    spoof = m.match("paypal.com.example-cdn.net")[0]
    keyword = m.match("paypal.example-cdn.net")[0]
    assert spoof.score > keyword.score


def test_suspicious_words_raise_score_and_are_explained():
    m = Matcher([Brand("PayPal", ["paypal.com"])])
    plain = m.match("paypal-shop.com")[0]
    phishy = m.match("paypal-login.com")[0]
    assert phishy.score > plain.score
    assert any("login" in r for r in phishy.reasons)


def test_min_score_filters_weak_matches():
    m = Matcher([Brand("PayPal", ["paypal.com"])], MatcherSettings(min_score=90))
    assert m.match("paypal.example.net") == []
    assert m.match("paypa1.com")


def test_short_keywords_are_not_used_for_substring_matching():
    m = Matcher([Brand("UPS", ["ups.com"])])
    assert m.match("groups.example.com") == []
    assert m.match("startups.io") == []


def test_ignore_patterns():
    m = Matcher([Brand("PayPal", ["paypal.com"])], MatcherSettings(ignore_patterns=[r"\.test$"]))
    assert m.match("paypa1.test") == []


@pytest.mark.parametrize("candidate, target, kind", [
    ("pypal", "paypal", "omission"),
    ("paypall", "paypal", "repetition"),
    ("pyapal", "paypal", "transposition"),
    ("paypak", "paypal", "keyboard_replacement"),
    ("p-aypal", "paypal", "hyphenation"),
    ("paypcl", "paypal", "bitsquat"),
    ("poypal", "paypal", "vowel_swap"),
])
def test_classify_typo(candidate, target, kind):
    assert classify_typo(candidate, target) == kind


def test_damerau_levenshtein():
    assert damerau_levenshtein("paypal", "paypal") == 0
    assert damerau_levenshtein("pyapal", "paypal") == 1
    assert damerau_levenshtein("paypla", "paypal") == 1
    assert damerau_levenshtein("kitten", "sitting") == 3


def test_helpers():
    assert defang("evil.example.com") == "evil[.]example[.]com"
    assert to_unicode("xn--pypal-4ve.com") == "pаypal.com"
    assert normalize("*.PayPal.com.") == "paypal.com"
    assert normalize("not a domain") is None
