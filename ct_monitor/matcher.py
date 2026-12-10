"""Lookalike-domain detection: homoglyphs, IDN, TLD swaps, typo permutations and combosquats."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache

import tldextract

from ct_monitor.homoglyphs import skeleton
from ct_monitor.models import Match

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)  # bundled PSL snapshot, no network

_QWERTY_ROWS = ("1234567890-", "qwertyuiop", "asdfghjkl", "zxcvbnm")
_VOWELS = set("aeiouy")
_VALID_HOST = re.compile(r"^[a-z0-9\-._*]+$")

SCORES = {
    "homoglyph": 95,
    "homoglyph_combosquat": 85,
    "idn_typo": 85,
    "tld_swap": 85,
    "typo_1": 80,
    "typo_2": 65,
    "brand_domain_in_subdomain": 75,
    "keyword_in_domain": 70,
    "keyword_in_subdomain": 60,
}
SUSPICIOUS_BONUS = 10


def _keyboard_neighbors() -> dict[str, set[str]]:
    grid = {ch: (r, c) for r, row in enumerate(_QWERTY_ROWS) for c, ch in enumerate(row)}
    out: dict[str, set[str]] = {ch: set() for ch in grid}
    for ch, (r, c) in grid.items():
        for other, (r2, c2) in grid.items():
            if other != ch and abs(r - r2) <= 1 and abs(c - c2) <= 1:
                out[ch].add(other)
    return out


KEYBOARD = _keyboard_neighbors()


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal string alignment distance (transpositions count as one edit)."""
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


def _bounded_distance(label: str, target: str, limit: int) -> int:
    """Edit distance, or ``limit + 1`` without computing it when lengths already rule it out."""
    if label == target:
        return 0
    if label.replace("-", "") == target:
        return 1  # hyphenation counts as one edit however many hyphens were added
    if abs(len(label) - len(target)) > limit:
        return limit + 1
    return damerau_levenshtein(label, target)


def classify_typo(candidate: str, target: str) -> str:
    """Name the single-edit typo that turns ``target`` into ``candidate``."""
    if "-" in candidate and candidate.replace("-", "") == target:
        return "hyphenation"
    lc, lt = len(candidate), len(target)
    if lc == lt - 1:
        for i in range(lt):
            if target[:i] + target[i + 1:] == candidate:
                return "omission"
    if lc == lt + 1:
        for i in range(lc):
            if candidate[:i] + candidate[i + 1:] == target:
                ch = candidate[i]
                neighbours = {candidate[i - 1] if i else "", candidate[i + 1] if i + 1 < lc else ""}
                if ch in neighbours:
                    return "repetition"
                if any(ch in KEYBOARD.get(n, ()) for n in neighbours if n):
                    return "keyboard_insertion"
                return "insertion"
    if lc == lt:
        diffs = [i for i in range(lc) if candidate[i] != target[i]]
        if len(diffs) == 2 and diffs[1] == diffs[0] + 1:
            i = diffs[0]
            if candidate[i] == target[i + 1] and candidate[i + 1] == target[i]:
                return "transposition"
        if len(diffs) == 1:
            a, b = candidate[diffs[0]], target[diffs[0]]
            xor = ord(a) ^ ord(b)
            if xor and xor & (xor - 1) == 0:
                return "bitsquat"
            if a in KEYBOARD.get(b, ()):
                return "keyboard_replacement"
            if a in _VOWELS and b in _VOWELS:
                return "vowel_swap"
            return "replacement"
    return f"edit_distance_{damerau_levenshtein(candidate, target)}"


def defang(domain: str) -> str:
    return domain.replace(".", "[.]")


def to_unicode(domain: str) -> str:
    labels = []
    for label in domain.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def normalize(domain: str) -> str | None:
    d = domain.strip().lower().rstrip(".")
    while d.startswith("*."):
        d = d[2:]
    if not d or " " in d or "." not in d:
        return None
    if not _VALID_HOST.match(d):
        try:
            d = d.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    return d


@lru_cache(maxsize=65536)
def split_domain(domain: str) -> tuple[str, str, str]:
    """Return (subdomain, registered label, public suffix)."""
    ext = _EXTRACT(domain)
    return ext.subdomain, ext.domain, ext.suffix


@dataclass
class Brand:
    name: str
    domains: list[str]
    keywords: list[str] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)
    trusted_issuers: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.domains = [d.lower() for d in self.domains]
        self.labels = {split_domain(d)[1] for d in self.domains if split_domain(d)[1]}
        self.suffixes = {split_domain(d)[2] for d in self.domains}
        self.allowed = set(self.domains) | {a.lower().lstrip("*.") for a in self.allow}
        self.keywords = sorted({k.lower() for k in self.keywords} | self.labels)
        # Skeletons are fixed per brand, so fold them once instead of per domain.
        self.label_skeletons = {t: skeleton(t) for t in self.labels}
        self.keyword_skeletons = {k: skeleton(k) for k in self.keywords}

    def is_allowed(self, domain: str) -> bool:
        return any(domain == a or domain.endswith("." + a) for a in self.allowed)

    def trusts_issuer(self, issuer: str) -> bool:
        """True when the cert came from the brand's own CA (e.g. its internal domains)."""
        issuer = issuer.lower()
        return any(t.lower() in issuer for t in self.trusted_issuers)


@dataclass
class MatcherSettings:
    min_score: int = 60
    max_edit_distance: int = 2
    min_keyword_length: int = 4
    min_typo_length: int = 5
    suspicious_words: list[str] = field(default_factory=lambda: [
        "login", "signin", "secure", "verify", "account", "update", "support",
        "wallet", "auth", "billing", "recovery", "unlock", "payment",
    ])
    ignore_patterns: list[str] = field(default_factory=list)


class Matcher:
    def __init__(self, brands: list[Brand], settings: MatcherSettings | None = None) -> None:
        self.brands = brands
        self.s = settings or MatcherSettings()
        self._ignore = [re.compile(p) for p in self.s.ignore_patterns]

    def match(self, raw_domain: str) -> list[Match]:
        domain = normalize(raw_domain)
        if domain is None or any(p.search(domain) for p in self._ignore):
            return []
        sub, label, suffix = split_domain(domain)
        if not label or not suffix:
            return []
        label_u = to_unicode(label)
        sub_u = to_unicode(sub)
        is_idn = "xn--" in domain
        label_sk = skeleton(label_u)
        sub_sk = skeleton(sub_u) if sub else ""
        found: list[Match] = []
        for brand in self.brands:
            if brand.is_allowed(domain):
                continue
            m = self._best_for_brand(brand, domain, sub, sub_sk, label, label_u, label_sk, suffix, is_idn)
            if m is None:
                continue
            hits = [w for w in self.s.suspicious_words if w in domain]
            if hits:
                m.score = min(100, m.score + SUSPICIOUS_BONUS)
                m.reasons.append("suspicious words: " + ", ".join(hits))
            if m.score >= self.s.min_score:
                found.append(m)
        return found

    def _best_for_brand(
        self, brand: Brand, domain: str, sub: str, sub_sk: str,
        label: str, label_u: str, label_sk: str, suffix: str, is_idn: bool,
    ) -> Match | None:
        cands: list[Match] = []

        def add(technique: str, score_key: str, detail: str) -> None:
            cands.append(Match(domain, brand.name, technique, SCORES[score_key], detail))

        for target, target_sk in brand.label_skeletons.items():
            if label == target and suffix not in brand.suffixes:
                add("tld_swap", "tld_swap", f".{suffix} instead of {'/'.join(sorted('.' + s for s in brand.suffixes))}")
            elif label_sk == target_sk and label_u != target:
                kind = "IDN/punycode" if is_idn else "ASCII lookalike"
                add("homoglyph", "homoglyph", f"{kind}; skeleton '{label_sk}' == '{target_sk}'")
            elif len(target) >= self.s.min_typo_length:
                limit = 1 if len(target) < 8 else self.s.max_edit_distance
                dist = _bounded_distance(label, target, limit)
                if 0 < dist <= limit:
                    add("typo", f"typo_{min(dist, 2)}", classify_typo(label, target))
                elif is_idn and 0 < _bounded_distance(label_sk, target_sk, limit) <= limit:
                    # e.g. 'pa' + Cyrillic 'а' + 'ypal': the punycode form is far from the
                    # brand, but its skeleton is one edit away.
                    add("homoglyph", "idn_typo",
                        f"IDN/punycode + {classify_typo(label_sk, target_sk)}; skeleton '{label_sk}'")

        for kw, kw_sk in brand.keyword_skeletons.items():
            if len(kw) < self.s.min_keyword_length:
                continue
            if kw in label and label != kw:
                add("combosquat", "keyword_in_domain", f"'{kw}' inside registered domain")
            elif kw_sk in label_sk and kw not in label:
                add("combosquat", "homoglyph_combosquat", f"lookalike of '{kw}' inside registered domain")
            elif kw in sub or (sub and kw_sk in sub_sk):
                brand_fqdn = next((d for d in brand.domains if d in sub), None)
                if brand_fqdn:
                    add("subdomain_spoof", "brand_domain_in_subdomain", f"'{brand_fqdn}' used as a subdomain")
                else:
                    add("subdomain_spoof", "keyword_in_subdomain", f"'{kw}' in subdomain")

        return max(cands, key=lambda m: m.score) if cands else None
