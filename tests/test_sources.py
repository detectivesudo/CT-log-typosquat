import json
import threading

from ct_monitor.sources import CertStreamSource, CrtShSource
from ct_monitor.store import Store


class FakeClient:
    def __init__(self, pages):
        self.pages = list(pages)

    def get_json(self, url, params=None):
        return self.pages.pop(0)


def _row(i, name):
    return {"id": i, "name_value": name, "common_name": name, "issuer_name": "C=US, O=Test CA",
            "not_before": "2026-11-24T00:00:00", "entry_timestamp": "2026-11-24T00:00:01"}


def test_crtsh_baselines_first_poll_then_yields_only_new_ids():
    store = Store(":memory:")
    client = FakeClient([
        [_row(1, "paypal-old.com")],
        [_row(1, "paypal-old.com"), _row(2, "paypa1.com\nwww.paypa1.com")],
    ])
    src = CrtShSource(client, store, threading.Event(), keywords=["paypal"])
    assert list(src._poll("paypal")) == []
    recs = list(src._poll("paypal"))
    assert len(recs) == 1
    assert set(recs[0].domains) == {"paypa1.com", "www.paypa1.com"}
    assert store.get_state("crtsh:paypal") == "2"


def test_certstream_parse():
    msg = {"message_type": "certificate_update", "data": {
        "cert_index": 5, "seen": 1.0,
        "leaf_cert": {"all_domains": ["*.PayPa1.com", "localhost"], "sha256": "ab", "issuer": {"O": "R3"}},
    }}
    rec = CertStreamSource._parse(json.dumps(msg))
    assert rec is not None and rec.domains == ("*.paypa1.com",) and rec.issuer == "R3"
    assert CertStreamSource._parse(json.dumps({"message_type": "heartbeat"})) is None
    assert CertStreamSource._parse("not json") is None
