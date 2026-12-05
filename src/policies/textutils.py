"""Text normalization helpers: defeat cheap obfuscation before rules run.

Normalization (applied to a *copy* used for detection):
  1. Unicode NFKC (full-width -> ASCII, ligatures, etc.)
  2. Strip zero-width / bidi format characters
  3. Map common Cyrillic/Greek look-alike letters to Latin
  4. Re-join letter-spaced words ("g u a r a n t e e d", "g-u-a-r...")
  5. Convert spoken digit runs ("four two four two ...") to numerals
"""
from __future__ import annotations

import re
import unicodedata

_FORMAT_CHARS = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "һ": "h", "ո": "n", "ᴀ": "a", "А": "A", "Е": "E", "О": "O", "Р": "P",
    "С": "C", "Х": "X", "І": "I", "Ο": "O", "ο": "o", "Α": "A", "Β": "B", "Ε": "E", "Ι": "I",
    "Κ": "K", "Μ": "M", "Ν": "N", "Τ": "T", "Υ": "Y", "ι": "i", "ν": "v",
})
_SPACED_LETTERS = [  # one consistent separator per run, so "e-e a" cannot swallow the next word
    re.compile(rf"(?<![A-Za-z])(?:[A-Za-z]{sep}){{3,}}[A-Za-z](?![A-Za-z])") for sep in (r"\-", "_", r"\.", r"\*", " ")
]
_DIGIT_WORDS = {"zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4",
                "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9"}
_DW = "|".join(_DIGIT_WORDS)
_SPOKEN_RUN = re.compile(rf"\b(?:{_DW})(?:[\s,.\-]+(?:{_DW})\b){{5,}}", re.IGNORECASE)
_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")


def normalize_text(s: str) -> str:
    if not s.isascii():
        s = unicodedata.normalize("NFKC", s)
        s = _FORMAT_CHARS.sub("", s)
        s = s.translate(_CONFUSABLES)
    if " " in s or "-" in s or "_" in s or "." in s or "*" in s:
        for rx_ in _SPACED_LETTERS:
            s = rx_.sub(lambda m: re.sub(r"[ \-_.*]", "", m.group(0)), s)
    low = s.lower()
    if "one" in low or "two" in low or "zero" in low or "oh" in low or "nine" in low or "three" in low:
        s = _SPOKEN_RUN.sub(
            lambda m: "".join(_DIGIT_WORDS[w.lower()] for w in re.findall(rf"{_DW}", m.group(0), re.IGNORECASE)),
            s,
        )
    return s


def split_sentences(text: str, max_chars: int = 1500) -> list[str]:
    """Split into sentences; over-long sentences are windowed to bound regex cost."""
    out: list[str] = []
    for part in _SENT_SPLIT.split(text):
        part = part.strip()
        if not part:
            continue
        if len(part) <= max_chars:
            out.append(part)
        else:
            step = max_chars - 100
            out.extend(part[i:i + max_chars] for i in range(0, len(part), step))
    return out


def luhn_valid(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


_DIGIT_RUN = re.compile(r"\d(?:[ \-]?\d){5,}")
_PAN_RE = re.compile(r"\b([A-Z]{5})(\d{4})([A-Z])\b")


def redact_pii(text: str) -> str:
    """Mask digit runs (keep last 4) and PAN-format IDs for storage in findings."""
    def _mask_run(m: re.Match) -> str:
        chars = list(m.group(0))
        idx = [i for i, c in enumerate(chars) if c.isdigit()]
        for i in idx[:-4]:
            chars[i] = "X"
        return "".join(chars)

    text = _DIGIT_RUN.sub(_mask_run, text)
    return _PAN_RE.sub("XXXXXXXXXX", text)
