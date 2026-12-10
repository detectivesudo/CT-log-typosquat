"""Build synthetic CT log entries with a throwaway self-signed cert and parse them back."""

import base64
import datetime as dt
import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from ct_monitor.ctlog import parse_entry, record_from_entry


def _cert_der(names: list[str]) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    issuer = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test CA")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def _u24(data: bytes) -> bytes:
    return len(data).to_bytes(3, "big") + data


def _header(entry_type: int, ts: int = 1_700_000_000_000) -> bytes:
    return struct.pack(">BBQH", 0, 0, ts, entry_type)


def test_parse_x509_entry():
    der = _cert_der(["paypa1.com", "www.paypa1.com"])
    leaf = _header(0) + _u24(der) + b"\x00\x00"
    item = {"leaf_input": base64.b64encode(leaf).decode(), "extra_data": base64.b64encode(_u24(b"")).decode()}
    parsed, entry_type, ts = parse_entry(item["leaf_input"], item["extra_data"])
    assert parsed == der and entry_type == 0 and ts == 1_700_000_000_000

    rec = record_from_entry(item, "https://log.example/", 7)
    assert rec is not None
    assert set(rec.domains) == {"paypa1.com", "www.paypa1.com"}
    assert rec.issuer == "Test CA" and rec.log_index == 7


def test_parse_precert_entry_uses_extra_data():
    der = _cert_der(["xn--pypal-4ve.com"])
    leaf = _header(1) + b"\x11" * 32 + _u24(b"tbs-placeholder") + b"\x00\x00"
    extra = _u24(der) + _u24(b"")
    parsed, entry_type, _ = parse_entry(base64.b64encode(leaf).decode(), base64.b64encode(extra).decode())
    assert parsed == der and entry_type == 1


def test_malformed_entry_is_skipped():
    item = {"leaf_input": base64.b64encode(b"\x00\x00garbage").decode(), "extra_data": ""}
    assert record_from_entry(item, "https://log.example/", 0) is None


class FakeLogClient:
    """Serves get-sth / get-entries for fake logs; a log mapped to None raises HTTP errors."""

    def __init__(self, logs, page=32):
        self.logs, self.page, self.calls = logs, page, []

    def get_json(self, url, params=None):
        import requests
        base, _, endpoint = url.partition("ct/v1/")
        self.calls.append((base, endpoint))
        entries = self.logs[base]
        if entries is None:
            raise requests.HTTPError("404 Client Error")
        if endpoint == "get-sth":
            return {"tree_size": len(entries)}
        start, end = params["start"], min(params["end"], params["start"] + self.page - 1)
        return {"entries": entries[start:end + 1]}


def _entry(name):
    leaf = _header(0) + _u24(_cert_der([name])) + b"\x00\x00"
    return {"leaf_input": base64.b64encode(leaf).decode(), "extra_data": base64.b64encode(_u24(b"")).decode()}


def test_tail_reuses_tree_head_and_skips_broken_log():
    import threading
    from ct_monitor.ctlog import CTLogSource
    from ct_monitor.store import Store

    good, bad = "https://good.example/", "https://bad.example/"
    entries = [_entry(f"host{i}.example.com") for i in range(100)]
    client = FakeLogClient({good: entries, bad: None}, page=10)
    stop = threading.Event()
    src = CTLogSource(client, Store(":memory:"), stop, logs=[bad, good],
                      batch_size=40, start="0", poll_interval=0)
    seen = []
    for rec in src:
        seen.append(rec.log_index)
        if len(seen) == 100:
            stop.set()
    assert seen == list(range(100))
    sth_calls = [c for c in client.calls if c == (good, "get-sth")]
    # 100 entries in 40-entry windows = 3 windows, but one tree head covers all of them
    assert len(sth_calls) == 1
