"""Map visually confusable characters to an ASCII 'skeleton' (a small subset of Unicode TR39)."""

from __future__ import annotations

import unicodedata

CONFUSABLES: dict[str, str] = {
    # Cyrillic
    "а": "a", "в": "b", "с": "c", "ԁ": "d", "е": "e", "һ": "h", "і": "i", "ј": "j",
    "к": "k", "ӏ": "l", "м": "m", "п": "n", "о": "o", "р": "p", "ԛ": "q", "г": "r",
    "ѕ": "s", "т": "t", "ц": "u", "ѵ": "v", "ԝ": "w", "х": "x", "у": "y", "ʐ": "z",
    "ё": "e", "ї": "i",
    # Greek
    "α": "a", "β": "b", "ϲ": "c", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "γ": "y", "ω": "w",
    # Latin lookalikes
    "ı": "i", "ɑ": "a", "ɡ": "g", "ł": "l", "ø": "o", "ð": "d", "þ": "p", "ß": "ss",
    # ASCII digit/letter swaps
    "0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "4": "a", "@": "a", "$": "s",
}

# Order matters: longer sequences first.
SEQUENCES: tuple[tuple[str, str], ...] = (
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
    ("ii", "u"),
)


def strip_accents(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def skeleton(label: str, *, sequences: bool = True) -> str:
    """Return a lowercase ASCII-ish form of ``label`` with confusables folded."""
    out = "".join(CONFUSABLES.get(ch, ch) for ch in label.lower())
    out = strip_accents(out)
    if sequences:
        for seq, repl in SEQUENCES:
            out = out.replace(seq, repl)
    return out
