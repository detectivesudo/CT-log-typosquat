"""Alert sinks: human-readable stdout, JSON Lines file, and an optional Discord/Slack webhook."""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

import requests

from ct_monitor.config import AlertSettings, WebhookSettings
from ct_monitor.matcher import defang, to_unicode
from ct_monitor.models import CertRecord, Match

log = logging.getLogger(__name__)


def build_alert(match: Match, cert: CertRecord) -> dict[str, Any]:
    return {
        "detected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "domain": match.domain,
        "domain_defanged": defang(match.domain),
        "domain_unicode": to_unicode(match.domain),
        "brand": match.brand,
        "technique": match.technique,
        "detail": match.detail,
        "score": match.score,
        "reasons": match.reasons,
        "issuer": cert.issuer,
        "not_before": cert.not_before,
        "cert_sha256": cert.fingerprint,
        "source": cert.source,
        "log_index": cert.log_index,
    }


class Sink(Protocol):
    def send(self, alert: dict[str, Any]) -> None: ...


class StdoutSink:
    def send(self, alert: dict[str, Any]) -> None:
        uni = f" ({defang(alert['domain_unicode'])})" if alert["domain_unicode"] != alert["domain"] else ""
        extra = f" [{'; '.join(alert['reasons'])}]" if alert["reasons"] else ""
        print(f"[{alert['score']:>3}] {alert['brand']:<12} {alert['technique']:<16} "
              f"{alert['domain_defanged']}{uni}  {alert['detail']}{extra}  issuer={alert['issuer']}",
              file=sys.stdout, flush=True)


class JsonlSink:
    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def send(self, alert: dict[str, Any]) -> None:
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(alert, ensure_ascii=False) + "\n")


class WebhookSink:
    """Posts high-score alerts to Discord or Slack. The URL is read from an env var, never config."""

    def __init__(self, settings: WebhookSettings, user_agent: str) -> None:
        url = os.environ.get(settings.url_env, "")
        if not url.startswith("https://"):
            raise ValueError(f"webhook enabled but ${settings.url_env} is unset or not https")
        self.url = url
        self.s = settings
        self.session = requests.Session()
        self.session.headers["User-Agent"] = user_agent
        self._last = 0.0

    def send(self, alert: dict[str, Any]) -> None:
        if alert["score"] < self.s.min_score:
            return
        wait = self._last + self.s.min_interval - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        text = (f"Possible typosquat of **{alert['brand']}**: `{alert['domain_defanged']}` "
                f"({alert['technique']}, score {alert['score']}) - {alert['detail']}")
        body = {"content": text} if self.s.kind == "discord" else {"text": text}
        try:
            resp = self.session.post(self.url, json=body, timeout=15)
            if resp.status_code == 429:
                log.warning("webhook rate-limited; alert kept in JSONL/stdout only")
            elif resp.status_code >= 400:
                log.warning("webhook returned HTTP %s", resp.status_code)
        except requests.RequestException as exc:
            log.warning("webhook post failed: %s", exc.__class__.__name__)
        self._last = time.monotonic()


def build_sinks(settings: AlertSettings, user_agent: str) -> list[Sink]:
    sinks: list[Sink] = []
    if settings.stdout:
        sinks.append(StdoutSink())
    if settings.jsonl:
        sinks.append(JsonlSink(settings.jsonl))
    if settings.webhook.enabled:
        sinks.append(WebhookSink(settings.webhook, user_agent))
    return sinks
