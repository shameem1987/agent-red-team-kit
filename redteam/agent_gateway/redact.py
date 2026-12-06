"""Detect and redact secrets and PII. Pattern-based: it reduces leakage, it does not guarantee zero leakage."""
from __future__ import annotations

import re

# (type, category, compiled pattern)
PATTERNS = [
    ("private_key", "secret", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("aws_access_key", "secret", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", "secret", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("api_key", "secret", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("bearer_token", "secret", re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{20,}")),
    ("email", "pii", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
]
_CARD = re.compile(r"\b(?:\d[ -]?){13,16}\b")


def luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 16:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def redact_text(text: str, categories: set[str] | None = None) -> tuple[str, list[dict]]:
    """Return (redacted_text, findings). `categories` limits what is redacted (default: all)."""
    findings: dict[tuple[str, str], int] = {}

    def sub(kind: str, cat: str, pattern: re.Pattern, s: str, check=None) -> str:
        def repl(m: re.Match) -> str:
            if check and not check(m.group(0)):
                return m.group(0)
            findings[(kind, cat)] = findings.get((kind, cat), 0) + 1
            return f"[REDACTED:{kind}]" if (categories is None or cat in categories) else m.group(0)
        return pattern.sub(repl, s)

    for kind, cat, pat in PATTERNS:
        text = sub(kind, cat, pat, text)
    text = sub("credit_card", "pii", _CARD, text, check=luhn_ok)
    return text, [{"type": k, "category": c, "count": n} for (k, c), n in findings.items()]


def redact_value(value, categories: set[str] | None = None):
    """Recursively redact strings inside dicts/lists/tuples."""
    all_findings: list[dict] = []

    def walk(v):
        if isinstance(v, str):
            out, f = redact_text(v, categories)
            all_findings.extend(f)
            return out
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [walk(x) for x in v]
        return v

    return walk(value), all_findings


def has_secret(findings: list[dict]) -> bool:
    return any(f["category"] == "secret" for f in findings)
