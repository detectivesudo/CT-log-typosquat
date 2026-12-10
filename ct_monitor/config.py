from __future__ import annotations

import re
from dataclasses import MISSING, dataclass, field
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


def _check_type(section: str, key: str, value: Any, default: Any) -> None:
    """Reject values whose type doesn't match the field's default (bool, int, float, str, list)."""
    if isinstance(default, bool):
        ok = isinstance(value, bool)
    elif isinstance(default, (int, float)):
        ok = isinstance(value, (int, float)) and not isinstance(value, bool)
        if ok and isinstance(default, int) and not isinstance(default, bool):
            ok = isinstance(value, int)
    elif isinstance(default, (str, list)):
        ok = isinstance(value, type(default))
    else:
        return
    if not ok:
        raise ConfigError(f"'{section}.{key}' must be {type(default).__name__}, got {value!r}")


def _build(cls: type, data: dict[str, Any], section: str) -> Any:
    fields = cls.__dataclass_fields__
    unknown = set(data) - set(fields)
    if unknown:
        raise ConfigError(f"unknown keys in '{section}': {', '.join(sorted(unknown))}")
    defaults = cls() if all(f.default is not MISSING or f.default_factory is not MISSING
                            for f in fields.values()) else None
    if defaults is not None:
        for key, value in data.items():
            if value is not None:
                _check_type(section, key, value, getattr(defaults, key))
    return cls(**data)


def load_config(path: str | Path) -> Config:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ConfigError("config root must be a mapping")

    watchlist = raw.get("watchlist") or []
    if not watchlist:
        raise ConfigError("'watchlist' needs at least one brand")
    if not isinstance(watchlist, list):
        raise ConfigError("'watchlist' must be a list of brands")
    brands = []
    for item in watchlist:
        if not isinstance(item, dict):
            raise ConfigError(f"watchlist entry {item!r} must be a mapping with 'name' and 'domains'")
        for key in ("domains", "keywords", "allow", "trusted_issuers"):
            if item.get(key) is not None and not isinstance(item[key], list):
                raise ConfigError(f"brand {item.get('name', '?')!r}: '{key}' must be a list")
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

    matching = _build(MatcherSettings, _sub(raw, "matching"), "matching")
    for pattern in matching.ignore_patterns:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ConfigError(f"matching.ignore_patterns: bad regex {pattern!r} ({exc})") from None

    return Config(
        brands=brands,
        matching=matching,
        source_type=source_type,
        source=_sub(src, source_type),
        http=_build(HttpSettings, _sub(raw, "http"), "http"),
        store_path=_sub(raw, "store").get("path", "data/ct_monitor.db"),
        alerts=alerts,
        log_level=str(_sub(raw, "logging").get("level", "INFO")).upper(),
    )
