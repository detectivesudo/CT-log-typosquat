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
