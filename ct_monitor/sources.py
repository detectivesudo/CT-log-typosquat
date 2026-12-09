"""Alternative certificate sources: crt.sh keyword polling and a CertStream-style websocket."""

from __future__ import annotations

import json
import logging
import random
import threading
from collections.abc import Iterator
from typing import Any

from ct_monitor.http import PoliteClient
from ct_monitor.models import CertRecord
from ct_monitor.store import Store

log = logging.getLogger(__name__)


class CrtShSource:
    """Poll crt.sh's JSON search for each keyword and yield certificates not seen before.

    crt.sh is a free community service: keep poll_interval long (hours, not seconds).
    """

    URL = "https://crt.sh/"

    def __init__(self, client: PoliteClient, store: Store, stop: threading.Event,
                 keywords: list[str], poll_interval: float = 3600.0,
                 baseline_first_poll: bool = True) -> None:
        self.client = client
        self.store = store
        self.stop = stop
        self.keywords = keywords
        self.poll_interval = poll_interval
        self.baseline_first_poll = baseline_first_poll

    def _poll(self, keyword: str) -> Iterator[CertRecord]:
        key = f"crtsh:{keyword}"
        last_id = int(self.store.get_state(key) or 0)
        rows: list[dict[str, Any]] = self.client.get_json(
            self.URL, {"q": f"%{keyword}%", "output": "json", "exclude": "expired"}
        ) or []
        new = sorted((r for r in rows if int(r.get("id", 0)) > last_id), key=lambda r: int(r["id"]))
        if not new:
            return
        self.store.set_state(key, str(new[-1]["id"]))
        if last_id == 0 and self.baseline_first_poll:
            log.info("crt.sh baseline for %r: %d existing certs recorded, not alerted", keyword, len(new))
            return
        for r in new:
            names = {n.strip().lower() for n in f"{r.get('name_value', '')}\n{r.get('common_name', '')}".split("\n")}
            yield CertRecord(
                domains=tuple(sorted(n for n in names if "." in n)),
                source="crtsh",
                fingerprint=f"crtsh:{r['id']}",
                issuer=str(r.get("issuer_name", "")),
                not_before=str(r.get("not_before", "")),
                seen_at=str(r.get("entry_timestamp", "")),
            )

    def __iter__(self) -> Iterator[CertRecord]:
        while not self.stop.is_set():
            for kw in self.keywords:
                yield from self._poll(kw)
            self.stop.wait(self.poll_interval)


class CertStreamSource:
    """Consume a CertStream-compatible websocket (e.g. a self-hosted certstream-server-go)."""

    def __init__(self, stop: threading.Event, url: str, user_agent: str = "") -> None:
        self.stop = stop
        self.url = url
        self.user_agent = user_agent

    def __iter__(self) -> Iterator[CertRecord]:
        try:
            from websockets.exceptions import WebSocketException
            from websockets.sync.client import connect
        except ImportError as exc:
            raise RuntimeError("source.type 'certstream' needs: pip install websockets") from exc

        attempt = 0
        while not self.stop.is_set():
            try:
                with connect(self.url, user_agent_header=self.user_agent or None,
                             open_timeout=20, max_size=2**22) as ws:
                    log.info("connected to %s", self.url)
                    attempt = 0
                    while not self.stop.is_set():
                        try:
                            raw = ws.recv(timeout=30)
                        except TimeoutError:
                            continue
                        rec = self._parse(raw)
                        if rec:
                            yield rec
            except (OSError, WebSocketException) as exc:
                wait = random.uniform(0, min(300, 2 * 2 ** attempt)) + 1
                attempt += 1
                log.warning("certstream error (%s); reconnecting in %.1fs", exc.__class__.__name__, wait)
                self.stop.wait(wait)

    @staticmethod
    def _parse(raw: str | bytes) -> CertRecord | None:
        try:
            msg = json.loads(raw)
        except ValueError:
            return None
        if msg.get("message_type") != "certificate_update":
            return None
        data = msg.get("data", {})
        leaf = data.get("leaf_cert", {})
        domains = tuple(d.lower() for d in leaf.get("all_domains", []) if "." in d)
        if not domains:
            return None
        return CertRecord(
            domains=domains,
            source="certstream",
            fingerprint=str(leaf.get("sha256") or leaf.get("fingerprint", "")),
            issuer=str(leaf.get("issuer", {}).get("O", "")),
            not_before=str(leaf.get("not_before", "")),
            log_index=data.get("cert_index"),
            seen_at=str(data.get("seen", "")),
        )
