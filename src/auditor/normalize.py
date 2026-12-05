"""Text normalisation for English and romanised Hinglish transcripts."""

from __future__ import annotations

import re
import unicodedata
from functools import lru_cache

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u00ad]")
_SPACED_LETTERS_RE = re.compile(
    r"(?<![a-z0-9])([a-z0-9])(?:[\s._-]+([a-z0-9])){2,}(?![a-z0-9])"
)
_REPEAT_3_RE = re.compile(r"([a-z])\1{2,}")
_REPEAT_2_RE = re.compile(r"([a-z])\1+")
_WHITESPACE_RE = re.compile(r"\s+")
_OBFUSCATE_PUNCT_RE = re.compile(r"(?<=[a-z0-9])[*_]+(?=[a-z0-9])")
_TOKEN_RE = re.compile(r"[a-z0-9@$!]+|[.,;!?'\-]+")
_PUNCT_SPACE_RE = re.compile(r"\s+([.,;!?])")
_CURRENCY_NUM_RE = re.compile(r"^(?:rs|inr)\d+$")
_HAS_ALPHA_RE = re.compile(r"[a-z]")

_LEET_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
    "!": "i",
})

# Spoken digit words (English + common romanised Hinglish)
_WORD_TO_DIGIT: dict[str, str] = {
    "zero": "0",
    "oh": "0",
    "shunya": "0",
    "zeroo": "0",
    "one": "1",
    "ek": "1",
    "two": "2",
    "do": "2",
    "three": "3",
    "teen": "3",
    "tin": "3",
    "four": "4",
    "char": "4",
    "chaar": "4",
    "five": "5",
    "paanch": "5",
    "panch": "5",
    "six": "6",
    "chhah": "6",
    "chhe": "6",
    "che": "6",
    "seven": "7",
    "saat": "7",
    "sat": "7",
    "eight": "8",
    "aath": "8",
    "ath": "8",
    "nine": "9",
    "nau": "9",
    "no": "9",  # handled carefully only inside multi-digit runs
}

# Common Hinglish / shorthand spelling normalisations
_HINGLISH_ALIASES: dict[str, str] = {
    "nhi": "nahi",
    "nahin": "nahi",
    "nahee": "nahi",
    "nai": "nahi",
    "kro": "karo",
    "karoo": "karo",
    "krna": "karna",
    "krenge": "karenge",
    "krwa": "karwa",
    "karwaenge": "karwayenge",
    "ayegi": "aayegi",
    "aaegi": "aayegi",
    "ayenge": "aayenge",
    "aaenge": "aayenge",
    "bhejenge": "bhejenge",
    "bhejunga": "bhejunga",
    "thaana": "thana",
    "thaaney": "thane",
    "goonda": "gunda",
    "goonde": "gunde",
    "gunday": "gunde",
    "ghr": "ghar",
    "gharwalon": "gharwale",
    "gharwaalon": "gharwale",
    "gharwalo": "gharwale",
    "samne": "saamne",
    "utar": "utaar",
    "utaarenge": "utaar",
    "todega": "tod",
    "todenge": "tod",
    "phodenge": "phod",
    "tmhare": "tumhare",
    "tumhre": "tumhare",
    "apke": "aapke",
    "aapka": "aapka",
    "apka": "aapka",
    "paisa": "paise",
    "pese": "paise",
    "rupaye": "rupees",
    "rupiye": "rupees",
    "rs": "rupees",
    "inr": "rupees",
    "kist": "emi",
    "kisht": "emi",
    "karz": "loan",
    "qarz": "loan",
    "udhar": "loan",
    "udhaar": "loan",
    "bakaya": "overdue",
    "baqaya": "overdue",
    "warrnt": "warrant",
    "varrant": "warrant",
    "giraftar": "arrest",
    "giraftari": "arrest",
    "chutiye": "chutiya",
    "chutya": "chutiya",
    "bhosdike": "bhosadike",
    "bsdk": "bhosadike",
    "madarchod": "madarchod",
    "mc": "madarchod",
    "bhenchod": "behenchod",
    "bc": "behenchod",
    "haramzada": "harami",
    "kamina": "kameena",
    "kamine": "kameena",
    "kutta": "kutta",
    "kutte": "kutta",
    "saala": "sala",
    "saale": "sala",
    "ullu": "idiot",
    "bewakoof": "bewakoof",
    "bevakuf": "bewakoof",
    "pagal": "pagal",
    "paagal": "pagal",
    "adhikar": "aadhaar",
    "adhar": "aadhaar",
    "aadhar": "aadhaar",
    "adhaar": "aadhaar",
}

_CLAUSE_SPLIT_RE = re.compile(
    r"[,.;!?]+|\b(?:toh|warna|varnam|otherwise|else|or else|but|lekin|magar|however|kyunki|because|phir|fir|agar|if|unless)\b|"
    r"\bto\b(?=\s+(?:hum|main|mai|aap|tum|police|cops|gunde|gunda|recovery|phir|fir|dekh|ghar|sab|unhe|unki)\b)"
)

_NEGATION_RE = re.compile(
    r"\b(?:not|never|no(?!\s+matter)|neither|nor|cannot|can't|cant|won't|wont|will not|"
    r"wouldn't|would not|don't|dont|do not|didn't|did not|nahi|mat|na)\b"
)


def _collapse_spaced(match: re.Match[str]) -> str:
    return re.sub(r"[\s._-]+", "", match.group(0))


def _deleet_token(token: str) -> str:
    # Preserve pure numbers and currency-prefixed numbers (e.g., 4500, rs4500)
    if token.isdigit() or _CURRENCY_NUM_RE.match(token):
        return token
    if _HAS_ALPHA_RE.search(token):
        return token.translate(_LEET_MAP)
    return token


@lru_cache(maxsize=16)
def normalize_text(text: str, *, compact: bool = False) -> str:
    """Normalise Unicode, case, spaced-out letters, leetspeak, repeats, and Hinglish variants."""
    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = _ZERO_WIDTH_RE.sub("", cleaned).lower()
    # Replace common obfuscating punctuation inside words while preserving clause boundaries
    cleaned = _OBFUSCATE_PUNCT_RE.sub("", cleaned)
    cleaned = _SPACED_LETTERS_RE.sub(_collapse_spaced, cleaned)

    tokens = _TOKEN_RE.findall(cleaned)
    norm_tokens: list[str] = []
    repeat_re = _REPEAT_2_RE if compact else _REPEAT_3_RE
    for tok in tokens:
        if tok in {".", ",", ";", "!", "?"}:
            norm_tokens.append(tok)
            continue
        tok = _deleet_token(tok)
        tok = repeat_re.sub(r"\1", tok)
        tok = _HINGLISH_ALIASES.get(tok, tok)
        norm_tokens.append(tok)

    joined = " ".join(norm_tokens)
    joined = _PUNCT_SPACE_RE.sub(r"\1", joined)
    return _WHITESPACE_RE.sub(" ", joined).strip()


def words_to_digit_sequences(text: str) -> list[str]:
    """Extract continuous digit runs formed from spoken digit words or single-digit tokens (min length 4)."""
    cleaned = unicodedata.normalize("NFKC", text).lower()
    cleaned = _ZERO_WIDTH_RE.sub("", cleaned)
    tokens = re.findall(r"[a-z0-9]+|[.,;!?()/:]", cleaned)

    runs: list[str] = []
    current: list[str] = []
    for tok in tokens:
        if len(tok) == 1 and tok.isdigit():
            current.append(tok)
        elif tok in _WORD_TO_DIGIT:
            # Avoid turning standalone English "no" into "9" unless already inside a digit run
            if tok == "no" and not current:
                continue
            current.append(_WORD_TO_DIGIT[tok])
        else:
            if len("".join(current)) >= 4:
                runs.append("".join(current))
            current = []
    if len("".join(current)) >= 4:
        runs.append("".join(current))
    return runs


def has_unsupported_non_latin_script(text: str) -> bool:
    """Return True if text contains substantial non-Latin letters (e.g., Devanagari)."""
    if text.isascii():
        return False
    latin = 0
    non_latin = 0
    for ch in text:
        if unicodedata.category(ch).startswith("L"):
            if "LATIN" in unicodedata.name(ch, ""):
                latin += 1
            else:
                non_latin += 1
    total = latin + non_latin
    if total == 0:
        return False
    return non_latin >= 3 or (non_latin / total) > 0.30


_HINGLISH_COND_TO_RE = re.compile(r"\b(?:nahi|na|mat)\b[^,.;!?]*?\s\b(to)\b(?=\s)")


def split_clauses(normalized_text: str) -> list[str]:
    """Split normalized text into local clauses for scoped negation checks."""
    clauses: list[str] = []
    for chunk in _CLAUSE_SPLIT_RE.split(normalized_text):
        part = chunk.strip()
        if not part:
            continue
        cond_match = _HINGLISH_COND_TO_RE.search(part)
        if cond_match:
            left = part[: cond_match.start(1)].strip()
            right = part[cond_match.end(1) :].strip()
            if left:
                clauses.append(left)
            if right:
                clauses.append(right)
        else:
            clauses.append(part)
    return clauses


def clause_negation_state(clause: str, match_start: int) -> str:
    """Classify negation relative to a matched phrase inside one clause.

    Returns:
        'NONE' if no negation in clause,
        'NEGATED' if a negation cue immediately precedes the match (within 5 tokens),
        'UNCERTAIN' if negation exists in the clause in an ambiguous position.
    """
    prefix = clause[:match_start]
    prefix_tokens = prefix.split()
    window = " ".join(prefix_tokens[-5:])
    if _NEGATION_RE.search(window):
        return "NEGATED"
    if _NEGATION_RE.search(clause):
        return "UNCERTAIN"
    return "NONE"
