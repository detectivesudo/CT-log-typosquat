from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ct_monitor.matcher import Brand, MatcherSettings

class ConfigError(ValueError):
    pass


@dataclass
class HttpSettings:
    user_agent: str = "ct-typosquat-monitor/0.1"
    timeout: float = 30.0
    min_request_interval: float = 1.0
    max_retries: int = 5


@dataclass
class WebhookSettings:
    enabled: bool = False
    kind: str = "discord"
    url_env: str = "CT_MONITOR_WEBHOOK_URL"
    min_interval: float = 2.0
    min_score: int = 80


@dataclass
class AlertSettings:
    stdout: bool = True
    jsonl: str | None = "data/alerts.jsonl"
    webhook: WebhookSettings = field(default_factory=WebhookSettings)


@dataclass
class Config:
    brands: list[Brand]
    matching: MatcherSettings
    source_type: str
    source: dict[str, Any]
    http: HttpSettings
    store_path: str
    alerts: AlertSettings
    log_level: str = "INFO"


def _sub(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key) or {}
    if not isinstance(value, dict):
        raise ConfigError(f"'{key}' must be a mapping")
    return value


def _build(cls: type, data: dict[str, Any], section: str) -> Any:
    known = cls.__dataclass_fields__.keys()
    unknown = set(data) - set(known)
    if unknown:
        raise ConfigError(f"unknown keys in '{section}': {', '.join(sorted(unknown))}")
    return cls(**data)


def load_config(path: str | Path) -> Config:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ConfigError("config root must be a mapping")

    watchlist = raw.get("watchlist") or []
    if not watchlist:
        raise ConfigError("'watchlist' needs at least one brand")
    brands = []
    for item in watchlist:
        if not item.get("domains"):
            raise ConfigError(f"brand {item.get('name', '?')!r} needs at least one domain")
        brands.append(Brand(
            name=item.get("name") or item["domains"][0],
            domains=list(item["domains"]),
            keywords=list(item.get("keywords") or []),
            allow=list(item.get("allow") or []),
            trusted_issuers=list(item.get("trusted_issuers") or []),
        ))

    src = _sub(raw, "source")
    source_type = src.get("type", "ctlog")
    if source_type not in {"ctlog", "crtsh", "certstream"}:
        raise ConfigError("source.type must be ctlog, crtsh or certstream")

    alerts_raw = dict(_sub(raw, "alerts"))
    webhook = _build(WebhookSettings, alerts_raw.pop("webhook", {}) or {}, "alerts.webhook")
    if webhook.kind not in {"discord", "slack"}:
        raise ConfigError("alerts.webhook.kind must be discord or slack")
    alerts = _build(AlertSettings, {**alerts_raw, "webhook": webhook}, "alerts")

    return Config(
        brands=brands,
        matching=_build(MatcherSettings, _sub(raw, "matching"), "matching"),
        source_type=source_type,
        source=_sub(src, source_type),
        http=_build(HttpSettings, _sub(raw, "http"), "http"),
        store_path=_sub(raw, "store").get("path", "data/ct_monitor.db"),
        alerts=alerts,
        log_level=str(_sub(raw, "logging").get("level", "INFO")).upper(),
    )
