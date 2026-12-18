"""WAF / challenge classification and the bypass mutation layer."""
from __future__ import annotations

import re

CHALLENGE_MARKERS = (
    "just a moment",
    "cf_chl_opt",
    "challenge-platform",
    "verify you are human",
    "turnstile",
    "checking your browser",
)

WAF_MARKERS = (
    "attention required",
    "you have been blocked",
    "access denied",
    "request blocked",
    "web application firewall",
    "mod_security",
    "modsecurity",
    "incapsula",
    "sucuri",
    "akamai",
    "ray id",
)


def classify_block(resp) -> str | None:
    """Return "challenge", "waf", or None.

    Only a real WAF block page counts as "waf" — not a challenge page and not
    a plain app-level 403 with no block-page markers.
    """
    if resp.status is None:
        return None
    body = (resp.body or "").lower()
    if any(m in body for m in CHALLENGE_MARKERS):
        return "challenge"
    if resp.status in (403, 406, 429, 503) and any(m in body for m in WAF_MARKERS):
        return "waf"
    return None


_KEYWORD_RE = re.compile(
    r"\b(SELECT|UNION|AND|OR|SLEEP|BENCHMARK|WAITFOR|DELAY|WHERE|FROM|ORDER|"
    r"BY|NULL|CAST|CASE|WHEN|THEN|ELSE|END|LIMIT|OFFSET|HAVING|GROUP)\b",
    re.IGNORECASE,
)


def _swap_case(payload: str) -> str:
    return _KEYWORD_RE.sub(lambda m: m.group(0).swapcase(), payload)


def waf_bypass_variants(payload: str) -> list[str]:
    """Mechanism-based mutations of a blocked payload — tried in order."""
    out: list[str] = []
    out.append(_swap_case(payload))
    out.append(payload.replace(" ", "/**/"))
    out.append(_swap_case(payload).replace(" ", "/**/"))
    if "-- -" in payload:
        out.append(payload.replace("-- -", "#"))
        out.append(payload.replace("-- -", "--"))
    if "'" in payload:
        out.append(payload.replace("'", "%27"))  # double-decode class WAFs
    seen: set[str] = set()
    uniq: list[str] = []
    for v in out:
        if v and v != payload and v not in seen:
            seen.add(v)
            uniq.append(v)
    return uniq
