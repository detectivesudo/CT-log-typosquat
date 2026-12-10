"""Minimal RFC 6962 client: tail a CT log via get-sth / get-entries and parse leaf certificates."""

from __future__ import annotations

import base64
import hashlib
import logging
import struct
import threading
from collections.abc import Generator, Iterator
from datetime import datetime, timezone

import requests
from cryptography import x509
from cryptography.x509.oid import NameOID

from ct_monitor.http import PoliteClient
from ct_monitor.models import CertRecord
from ct_monitor.store import Store

log = logging.getLogger(__name__)

X509_ENTRY, PRECERT_ENTRY = 0, 1


def _read_u24(buf: bytes, offset: int) -> tuple[int, int]:
    return int.from_bytes(buf[offset:offset + 3], "big"), offset + 3


def parse_entry(leaf_input_b64: str, extra_data_b64: str) -> tuple[bytes, int, int]:
    """Return (certificate DER, entry type, timestamp ms) for one get-entries item.

    MerkleTreeLeaf = version(1) | leaf_type(1) | timestamp(8) | entry_type(2) | entry.
    For precerts the leaf only holds the TBSCertificate, so the full precertificate
    is taken from extra_data (PrecertChainEntry), which the x509 parser can read.
    """
    leaf = base64.b64decode(leaf_input_b64)
    version, leaf_type, timestamp, entry_type = struct.unpack(">BBQH", leaf[:12])
    if version != 0 or leaf_type != 0:
        raise ValueError(f"unsupported leaf version/type {version}/{leaf_type}")
    if entry_type == X509_ENTRY:
        length, off = _read_u24(leaf, 12)
        return leaf[off:off + length], entry_type, timestamp
    if entry_type == PRECERT_ENTRY:
        extra = base64.b64decode(extra_data_b64)
        length, off = _read_u24(extra, 0)
        return extra[off:off + length], entry_type, timestamp
    raise ValueError(f"unknown entry type {entry_type}")


def cert_domains(cert: x509.Certificate) -> list[str]:
    names: list[str] = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names.extend(san.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        pass
    for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        if isinstance(attr.value, str) and "." in attr.value:
            names.append(attr.value)
    return list(dict.fromkeys(n.lower() for n in names))


def record_from_entry(item: dict[str, str], log_url: str, index: int) -> CertRecord | None:
    try:
        der, entry_type, ts = parse_entry(item["leaf_input"], item["extra_data"])
        cert = x509.load_der_x509_certificate(der)
        domains = cert_domains(cert)
    except Exception as exc:  # malformed or exotic entries shouldn't stop the tail
        log.debug("skipping %s#%d: %s", log_url, index, exc)
        return None
    if not domains:
        return None
    try:
        issuer = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value
    except IndexError:
        issuer = cert.issuer.rfc4514_string()
    return CertRecord(
        domains=tuple(domains),
        source=f"ctlog:{log_url}",
        fingerprint=hashlib.sha256(der).hexdigest(),
        issuer=str(issuer),
        not_before=cert.not_valid_before_utc.isoformat(),
        log_index=index,
        seen_at=datetime.fromtimestamp(ts / 1000, tz=timezone.utc).isoformat(),
    )


class CTLogSource:
    """Round-robin tail of one or more CT logs, resuming from a cursor saved in SQLite."""

    def __init__(self, client: PoliteClient, store: Store, stop: threading.Event,
                 logs: list[str], batch_size: int = 256, poll_interval: float = 10.0,
                 start: str | int = "tail", max_lag: int = 100_000) -> None:
        self.client = client
        self.store = store
        self.stop = stop
        self.logs = [u.rstrip("/") + "/" for u in logs]
        self.batch_size = batch_size
        self.poll_interval = poll_interval
        self.start = str(start)
        self.max_lag = max_lag
        self._idle = False

    def _cursor(self, url: str, tree_size: int) -> int:
        saved = self.store.get_state(f"ctlog:{url}")
        if saved is not None:
            cursor = int(saved)
        elif self.start.isdigit():
            cursor = int(self.start)
        else:
            cursor = max(0, tree_size - self.batch_size)
        if tree_size - cursor > self.max_lag:
            log.warning("%s is %d entries behind; skipping ahead to the tail", url, tree_size - cursor)
            cursor = max(0, tree_size - self.batch_size)
        return cursor

    def _tail_once(self, url: str, sizes: dict[str, int]) -> Generator[CertRecord, None, bool]:
        """Read one batch window from ``url``; return True if the log still has a backlog."""
        saved = self.store.get_state(f"ctlog:{url}")
        tree_size = sizes.get(url)
        # Only ask for a new tree head once the cached one is used up: while catching up,
        # that saves one request in every ~9 for get-entries.
        if tree_size is None or saved is None or int(saved) >= tree_size:
            tree_size = int(self.client.get_json(url + "ct/v1/get-sth")["tree_size"])
            sizes[url] = tree_size
        cursor = self._cursor(url, tree_size)
        end = min(cursor + self.batch_size, tree_size) - 1
        while cursor <= end and not self.stop.is_set():
            data = self.client.get_json(url + "ct/v1/get-entries", {"start": cursor, "end": end})
            entries = data.get("entries", [])
            if not entries:
                break
            for offset, item in enumerate(entries):
                rec = record_from_entry(item, url, cursor + offset)
                if rec:
                    yield rec
            cursor += len(entries)
            self.store.set_state(f"ctlog:{url}", str(cursor))
        return tree_size - cursor > 0

    def __iter__(self) -> Iterator[CertRecord]:
        sizes: dict[str, int] = {}
        while not self.stop.is_set():
            caught_up = True
            for url in self.logs:
                try:
                    if (yield from self._tail_once(url, sizes)):
                        caught_up = False
                except (requests.RequestException, RuntimeError, ValueError, KeyError) as exc:
                    # One retired or misbehaving log shouldn't stop the others.
                    log.warning("%s failed (%s: %s); retrying next round", url, exc.__class__.__name__, exc)
                    sizes.pop(url, None)
            if caught_up:
                if not self._idle:
                    log.info("caught up with %d log(s); waiting for new entries", len(self.logs))
                self._idle = True
                self.stop.wait(self.poll_interval)
            else:
                self._idle = False
