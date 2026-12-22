"""Check whether a password appears in known breach corpora.

Uses Have I Been Pwned's free range API: only the first 5 characters of the
password's SHA-1 hash are sent, and the match happens locally. The password
itself is never transmitted, logged or stored.
"""

import hashlib

import httpx

from core.config import REQUEST_TIMEOUT, USER_AGENT


def count_exposures(password: str) -> int:
    """Number of times the password was seen in breaches (0 = not found)."""
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    r = httpx.get(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
        timeout=REQUEST_TIMEOUT,
    )
    r.raise_for_status()
    for line in r.text.splitlines():
        candidate, _, count = line.partition(":")
        if candidate == suffix:
            return int(count)
    return 0
