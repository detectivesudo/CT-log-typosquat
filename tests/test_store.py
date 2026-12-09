from ct_monitor.models import CertRecord, Match
from ct_monitor.store import Store


def test_alerts_are_deduplicated_per_domain_and_brand():
    store = Store(":memory:")
    cert = CertRecord(domains=("paypa1.com",), source="test", fingerprint="abc")
    m = Match("paypa1.com", "PayPal", "homoglyph", 95)
    assert store.record(m, cert) is True
    assert store.record(m, cert) is False
    assert store.record(Match("paypa1.com", "Other", "typo", 80), cert) is True
    hits = store.conn.execute("SELECT hits FROM alerts WHERE brand = 'PayPal'").fetchone()[0]
    assert hits == 2


def test_state_round_trip():
    store = Store(":memory:")
    assert store.get_state("ctlog:x") is None
    store.set_state("ctlog:x", "10")
    store.set_state("ctlog:x", "42")
    assert store.get_state("ctlog:x") == "42"


def test_trusted_issuer_suppresses_brand_owned_certs():
    from ct_monitor.matcher import Brand, Matcher
    from ct_monitor.monitor import process

    matcher = Matcher([Brand("Microsoft", ["microsoft.com"], trusted_issuers=["Microsoft Corporation"])])
    own = CertRecord(domains=("api.microsoft-int.com",), source="t", issuer="Microsoft Corporation")
    other = CertRecord(domains=("microsoft-login.top",), source="t", issuer="Let's Encrypt")
    store = Store(":memory:")
    assert process(own, matcher, store, []) == 0
    assert process(other, matcher, store, []) == 1
