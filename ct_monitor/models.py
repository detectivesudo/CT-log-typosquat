from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class CertRecord:
    """One certificate (or precertificate) seen in a CT source."""

    domains: tuple[str, ...]
    source: str
    fingerprint: str = ""
    issuer: str = ""
    not_before: str = ""
    log_index: int | None = None
    seen_at: str = ""


@dataclass
class Match:
    """A watched brand that a certificate domain appears to imitate."""

    domain: str
    brand: str
    technique: str
    score: int
    detail: str = ""
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
