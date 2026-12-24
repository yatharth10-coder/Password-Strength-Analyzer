"""Pure-Python strength analysis and cryptographically secure generation.

The score is an educational heuristic, not a probability or a crack-time promise.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import math
from pathlib import Path
import re
import secrets
import string
import unicodedata

MAX_PASSWORD_LENGTH = 512
MIN_RECOMMENDED_LENGTH = 15
GENERATOR_MIN = 16
GENERATOR_MAX = 128
GROUPS = {
    "lowercase": string.ascii_lowercase,
    "uppercase": string.ascii_uppercase,
    "digits": string.digits,
    "symbols": string.punctuation,
}
COMMON_ROOTS = (
    "password", "qwerty", "letmein", "welcome", "admin", "123456",
    "iloveyou", "changeme", "abcdef", "asdfgh", "football", "superman",
)
LEET = str.maketrans({"@": "a", "4": "a", "0": "o", "3": "e", "5": "s", "$": "s", "7": "t", "1": "i", "!": "i"})
WORDLIST = Path(__file__).resolve().parent.parent / "data" / "common_passwords.txt"


def _load_common() -> frozenset[str]:
    return frozenset(
        line.strip().casefold()
        for line in WORDLIST.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )


COMMON_PASSWORDS = _load_common()


@dataclass(frozen=True)
class Rule:
    name: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class Finding:
    name: str
    detail: str


@dataclass(frozen=True)
class Analysis:
    length: int
    unique_characters: int
    unique_ratio: float
    pool_size: int
    entropy_bits: float
    entropy_note: str
    score: int
    verdict: str
    common_password: bool
    categories: dict[str, bool]
    score_breakdown: dict[str, int]
    checks: tuple[Rule, ...]
    findings: tuple[Finding, ...]
    recommendations: tuple[str, ...]

    def to_dict(self) -> dict:
        return asdict(self)


def validate_password(password: str) -> None:
    if not isinstance(password, str):
        raise ValueError("Password must be text.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password must have at most {MAX_PASSWORD_LENGTH} characters.")
    if any(unicodedata.category(c) in {"Cc", "Cs"} for c in password):
        raise ValueError("Control characters and invalid Unicode are not supported.")


def _categories(password: str) -> dict[str, bool]:
    return {
        "lowercase": any(c.islower() for c in password),
        "uppercase": any(c.isupper() for c in password),
        "digits": any(c.isdecimal() for c in password),
        "symbols": any(unicodedata.category(c)[0] in "PS" for c in password),
    }


def _pool_size(password: str) -> int:
    # Infer ASCII character pools and count observed non-ASCII code points.
    # For Unicode there is no known sampling alphabet; this is illustrative.
    pool = sum(len(chars) for chars in GROUPS.values() if any(c in chars for c in password))
    pool += int(" " in password)
    pool += len({c for c in password if not c.isascii()})
    return pool


def calculate_entropy(password: str) -> float:
    """Return n * log2(estimated alphabet size), in bits (idealized)."""
    validate_password(password)
    pool = _pool_size(password)
    return round(len(password) * math.log2(pool), 2) if pool > 1 else 0.0


def verdict_for(score: int, *, empty: bool = False) -> str:
    if empty:
        return "Not analyzed"
    if score < 40:
        return "Weak"
    if score < 60:
        return "Moderate"
    if score < 80:
        return "Strong"
    return "Very strong"


def _has_sequence(password: str) -> bool:
    text = password.casefold()
    for alphabet in ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"):
        # Detect four contiguous characters forwards or backwards.
        for sequence in (alphabet, alphabet[::-1]):
            if any(sequence[i:i+4] in text for i in range(len(sequence) - 3)):
                return True
    return False


def _repeated_block(password: str) -> bool:
    # Two copies covering the whole value, or three adjacent copies of a short block.
    text = password.casefold()
    n = len(text)
    if any(n % width == 0 and text == text[:width] * (n // width)
           for width in range(1, n // 2 + 1)):
        return n >= 4
    return bool(re.search(r"(.{2,8})\1\1", text))


def analyze_password(password: str) -> Analysis:
    validate_password(password)
    length = len(password)
    unique = len(set(password))
    ratio = unique / length if length else 0.0
    categories = _categories(password)
    pool = _pool_size(password)
    entropy = calculate_entropy(password)
    lowered = password.casefold()
    common = bool(password) and lowered.strip() in COMMON_PASSWORDS
    normalized = lowered.translate(LEET)
    root = re.sub(r"[^a-z]", "", normalized)
    common_pattern = not common and any(token in lowered or token in normalized for token in COMMON_ROOTS)
    common_pattern = common_pattern or (not common and len(root) >= 4 and root in COMMON_PASSWORDS)
    repeated_run = bool(re.search(r"(.)\1{2,}", lowered))
    repeated_block = _repeated_block(password)
    sequence = _has_sequence(password)
    low_diversity = length >= 8 and ratio < 0.40
    findings: list[Finding] = []
    tips: list[str] = []
    if common:
        findings.append(Finding("Common password", "Exact match in the included demonstration blocklist."))
        tips.append("Replace this password entirely; small changes to common passwords are predictable.")
    if common_pattern:
        findings.append(Finding("Predictable word", "Contains a common password fragment or recognizable variant."))
        tips.append("Avoid common words and predictable substitutions such as @ for a.")
    if sequence:
        findings.append(Finding("Sequential characters", "Contains a four-character alphabet, number or keyboard sequence."))
        tips.append("Avoid sequences such as abcd, 1234 and qwer.")
    if repeated_run or repeated_block:
        findings.append(Finding("Repetition", "Repeated characters or repeating character blocks were detected."))
        tips.append("Avoid repeating characters and patterns.")
    if low_diversity:
        findings.append(Finding("Low character diversity", "Fewer than 40% of the characters are unique."))
        tips.append("Choose a more varied random password or a randomly selected passphrase.")
    if length < MIN_RECOMMENDED_LENGTH:
        tips.append(f"Use at least {MIN_RECOMMENDED_LENGTH} characters for this educational assessment.")
    if password and sum(categories.values()) < 3:
        tips.append("For random character passwords, consider using more character categories.")

    length_points = min(length, 20) * 2
    complexity_points = 10 * sum(categories.values())
    entropy_points = min(20, int(entropy / 4))
    base = length_points + complexity_points + entropy_points
    score = base
    if length < 8:
        score = min(score, 39)
    elif length < MIN_RECOMMENDED_LENGTH:
        score = min(score, 59)
    if common_pattern or repeated_block or low_diversity:
        score = min(score, 39)
    if sequence:
        score = min(max(0, score - 10), 59)
    if repeated_run:
        score = min(max(0, score - 8), 79)
    if common or not password:
        score = 0

    if password:
        tips.append("Use a unique password for each account and enable multifactor authentication.")
    else:
        tips = ["Enter a sample password to start the analysis."]
    checks = (
        Rule("Recommended length", length >= MIN_RECOMMENDED_LENGTH, f"{length} / {MIN_RECOMMENDED_LENGTH} characters"),
        Rule("Lowercase letters", categories["lowercase"], "10 complexity points"),
        Rule("Uppercase letters", categories["uppercase"], "10 complexity points"),
        Rule("Decimal digits", categories["digits"], "10 complexity points"),
        Rule("Symbols", categories["symbols"], "10 complexity points"),
        Rule("Not on local blocklist", bool(password) and not common, "Exact case-insensitive lookup"),
        Rule("No detected predictable patterns", bool(password) and not (common_pattern or sequence or repeated_run or repeated_block), "Word, sequence and repetition checks"),
        Rule("Character diversity", bool(password) and ratio >= 0.40, f"{ratio:.0%} unique characters"),
    )
    note = "Idealized estimate assuming independent uniform picks from the inferred alphabet; not actual guessing resistance."
    if any(not c.isascii() for c in password):
        note += " Unicode alphabet size is unknown; observed non-ASCII characters are counted only."
    return Analysis(
        length, unique, round(ratio, 4), pool, entropy, note, score,
        verdict_for(score, empty=not password), common, categories,
        {"length": length_points, "complexity": complexity_points, "entropy": entropy_points, "deductions": base - score},
        checks, tuple(findings), tuple(dict.fromkeys(tips)),
    )


def generate_password(length: int = 24, *, lowercase: bool = True, uppercase: bool = True,
                      digits: bool = True, symbols: bool = True) -> str:
    """Generate uniformly from the selected alphabet, rejecting missing categories."""
    if type(length) is not int or not GENERATOR_MIN <= length <= GENERATOR_MAX:
        raise ValueError(f"Length must be an integer between {GENERATOR_MIN} and {GENERATOR_MAX}.")
    flags = (lowercase, uppercase, digits, symbols)
    if any(type(flag) is not bool for flag in flags):
        raise ValueError("Character group options must be true or false.")
    groups = [group for group, enabled in zip(GROUPS.values(), flags) if enabled]
    if not groups:
        raise ValueError("Select at least one character group.")
    alphabet = "".join(groups)
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in group for c in password) for group in groups):
            return password
