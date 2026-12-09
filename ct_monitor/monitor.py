"""Wire a certificate source to the matcher, the de-dup store and the alert sinks."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Iterable

from ct_monitor.alerts import Sink, build_alert, build_sinks
from ct_monitor.config import Config
from ct_monitor.ctlog import CTLogSource
from ct_monitor.http import PoliteClient, Stopped
from ct_monitor.matcher import Matcher
from ct_monitor.models import CertRecord
from ct_monitor.sources import CertStreamSource, CrtShSource
from ct_monitor.store import Store

log = logging.getLogger(__name__)


def build_source(cfg: Config, store: Store, stop: threading.Event) -> Iterable[CertRecord]:
    opts = dict(cfg.source)
    if cfg.source_type == "ctlog":
        client = PoliteClient(cfg.http, stop)
        opts.setdefault("logs", ["https://ct.googleapis.com/logs/us1/argon2027h1/"])
        return CTLogSource(client, store, stop, **opts)
    if cfg.source_type == "crtsh":
        client = PoliteClient(cfg.http, stop)
        opts.setdefault("keywords", sorted({k for b in cfg.brands for k in b.keywords}))
        return CrtShSource(client, store, stop, **opts)
    return CertStreamSource(stop, url=opts.get("url", "wss://certstream.calidog.io/"),
                            user_agent=cfg.http.user_agent)


def process(record: CertRecord, matcher: Matcher, store: Store, sinks: list[Sink]) -> int:
    new = 0
    trusted = {b.name for b in matcher.brands if b.trusts_issuer(record.issuer)}
    for domain in record.domains:
        for match in matcher.match(domain):
            if match.brand in trusted:
                continue
            if store.record(match, record):
                new += 1
                alert = build_alert(match, record)
                for sink in sinks:
                    sink.send(alert)
    return new


def run(cfg: Config, stop: threading.Event, max_certs: int | None = None,
        stats_every: float = 60.0) -> dict[str, int]:
    store = Store(cfg.store_path)
    matcher = Matcher(cfg.brands, cfg.matching)
    sinks = build_sinks(cfg.alerts, cfg.http.user_agent)
    stats = {"certs": 0, "domains": 0, "alerts": 0}
    last_report = time.monotonic()
    log.info("watching %d brand(s) via %s", len(cfg.brands), cfg.source_type)
    try:
        for record in build_source(cfg, store, stop):
            stats["certs"] += 1
            stats["domains"] += len(record.domains)
            stats["alerts"] += process(record, matcher, store, sinks)
            if time.monotonic() - last_report >= stats_every:
                log.info("processed %(certs)d certs / %(domains)d names, %(alerts)d new alerts", stats)
                last_report = time.monotonic()
            if (max_certs and stats["certs"] >= max_certs) or stop.is_set():
                break
    except Stopped:
        pass
    finally:
        store.close()
    log.info("stopped: %(certs)d certs / %(domains)d names, %(alerts)d new alerts", stats)
    return stats
