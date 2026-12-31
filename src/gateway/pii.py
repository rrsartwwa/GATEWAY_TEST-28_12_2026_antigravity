"""Deterministic PII scanner and redactor baseline.

NOTE: This module is a deterministic baseline based on regular expressions and
mathematical checksum validation (PESEL checksum + calendar date, IBAN mod-97,
payment card Luhn). It is NOT a full NER/ML PII detection engine and must be
complemented by domain-specific controls where unstructured sensitive entities
(e.g., free-text person names or addresses) require higher recall.
"""

from __future__ import annotations

import calendar
import re

VALID_PII_ACTIONS = frozenset({"redact", "block", "allow"})

_PESEL_WEIGHTS = (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)

_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_PESEL_RE = re.compile(r"(?<!\d)(\d{11})(?!\d)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[ -]?\d{2,3}[ -]?\d{3}[ -]?\d{3,4}(?:[ -]?\d{2,3})?"
    r"|\d{3}[ -]\d{3}[ -]\d{3}"
    r"|\d{2}[ -]\d{3}[ -]\d{2}[ -]\d{2})(?!\w)"
)


class PIIBlockedError(Exception):
    """Raised when PII is detected and pii_policy_action is 'block' (HTTP 422).

    Error messages intentionally omit raw PII values.
    """

    status_code: int = 422
    code: str = "pii_blocked"

    def __init__(self, detected_types: list[str]) -> None:
        self.detected_types = list(detected_types)
        types_label = ", ".join(self.detected_types) if self.detected_types else "unknown"
        super().__init__(f"Request blocked by PII policy; detected categories: {types_label}")


def is_valid_pesel(value: str) -> bool:
    """Validate an 11-digit Polish PESEL number (calendar date + mod-10 checksum)."""
    if len(value) != 11 or not value.isdigit():
        return False
    digits = [int(ch) for ch in value]
    yy = digits[0] * 10 + digits[1]
    mm = digits[2] * 10 + digits[3]
    dd = digits[4] * 10 + digits[5]

    if 1 <= mm <= 12:
        year, month = 1900 + yy, mm
    elif 21 <= mm <= 32:
        year, month = 2000 + yy, mm - 20
    elif 41 <= mm <= 52:
        year, month = 2100 + yy, mm - 40
    elif 61 <= mm <= 72:
        year, month = 2200 + yy, mm - 60
    elif 81 <= mm <= 92:
        year, month = 1800 + yy, mm - 80
    else:
        return False

    max_day = calendar.monthrange(year, month)[1]
    if not (1 <= dd <= max_day):
        return False

    weighted = sum(d * w for d, w in zip(digits[:10], _PESEL_WEIGHTS))
    check = (10 - (weighted % 10)) % 10
    return check == digits[10]


def is_valid_iban(raw: str) -> bool:
    """Validate an ISO 13616 IBAN using exact mod-97 arithmetic."""
    cleaned = re.sub(r"[ -]", "", raw).upper()
    if not (15 <= len(cleaned) <= 34):
        return False
    if not cleaned[:2].isalpha() or not cleaned[2:4].isdigit():
        return False
    if not cleaned.isalnum():
        return False
    if cleaned.startswith("PL") and len(cleaned) != 28:
        return False

    rearranged = cleaned[4:] + cleaned[:4]
    remainder = 0
    for ch in rearranged:
        if ch.isdigit():
            remainder = (remainder * 10 + int(ch)) % 97
        else:
            val = ord(ch) - ord("A") + 10
            remainder = (remainder * 100 + val) % 97
    return remainder == 1


def is_valid_luhn_card(raw: str) -> bool:
    """Validate a 13-19 digit payment card number using the Luhn checksum."""
    digits_str = re.sub(r"[ -]", "", raw)
    if not (13 <= len(digits_str) <= 19) or not digits_str.isdigit():
        return False
    if len(set(digits_str)) == 1:
        return False

    total = 0
    for idx, ch in enumerate(reversed(digits_str)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _redact_matches(
    text: str,
    pattern: re.Pattern[str],
    validator,
    replacement: str,
    pii_type: str,
    detected: list[str],
) -> str:
    found = False

    def _sub(match: re.Match[str]) -> str:
        nonlocal found
        token = match.group(0)
        if validator is None or validator(token):
            found = True
            return replacement
        return token

    out = pattern.sub(_sub, text)
    if found and pii_type not in detected:
        detected.append(pii_type)
    return out


def scan_and_apply_pii_policy(text: str, action: str) -> tuple[str, list[str]]:
    """Scan text with deterministic validators and apply 'redact', 'block', or 'allow'.

    Returns (processed_text, detected_categories).
    When action == 'block' and any PII is detected, raises PIIBlockedError without
    exposing raw PII values. Unknown actions fail closed with ValueError.
    """
    normalized_action = (action or "").strip().lower()
    if normalized_action not in VALID_PII_ACTIONS:
        raise ValueError(f"Unsupported pii_policy_action: {action!r}")

    if normalized_action == "allow":
        return text, []

    detected: list[str] = []
    # Order matters: check structured/checksummed tokens before generic phone patterns.
    redacted = _redact_matches(text, _IBAN_RE, is_valid_iban, "[REDACTED_IBAN]", "iban", detected)
    redacted = _redact_matches(redacted, _CARD_RE, is_valid_luhn_card, "[REDACTED_CARD]", "card", detected)
    redacted = _redact_matches(redacted, _PESEL_RE, is_valid_pesel, "[REDACTED_PESEL]", "pesel", detected)
    redacted = _redact_matches(redacted, _EMAIL_RE, None, "[REDACTED_EMAIL]", "email", detected)
    redacted = _redact_matches(redacted, _PHONE_RE, None, "[REDACTED_PHONE]", "phone", detected)

    if normalized_action == "block" and detected:
        raise PIIBlockedError(detected)
    return redacted, detected
