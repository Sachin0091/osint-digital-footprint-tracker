"""Username enumeration across public platforms (Sherlock-style).

Checks whether a given username has a registered profile on each site listed
in data/sites.json, either by HTTP status code or by looking for a known
"not found" string in the response body. Site definitions carry a confidence
rating since platforms change their markup/behavior over time and some
(client-rendered SPAs, aggressive bot protection) can't be checked reliably
without a browser or authenticated API access.

Optionally also checks common permutations of the base username (people
rarely reuse one exact handle on every platform), tagging each hit with
which variant matched.
"""

import asyncio
import json
import random
import re
import string
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from core.config import MAX_CONCURRENCY, REQUEST_TIMEOUT, USER_AGENT

SITES_PATH = Path(__file__).resolve().parent.parent / "data" / "sites.json"

# Handles are substituted into URLs, including the hostname on some sites
# ("{}.tumblr.com"), so anything outside this set could redirect a request.
_USERNAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,63}")
_LOGIN_PATH_RE = re.compile(r"/(login|signin|sign_in|accounts/login)\b", re.I)

_SUFFIXES = ["", "1", "01", "123", "_", ".", "official", "real"]


@dataclass
class SiteResult:
    site: str
    url: str
    exists: bool | None  # None = inconclusive (network error, blocked, etc.)
    category: str
    confidence: str
    variant: str = ""
    error: str | None = None


@dataclass
class UsernameReport:
    username: str
    found: list[SiteResult] = field(default_factory=list)
    not_found: list[SiteResult] = field(default_factory=list)
    inconclusive: list[SiteResult] = field(default_factory=list)
    variants_checked: list[str] = field(default_factory=list)


def generate_permutations(base: str, max_variants: int = 8) -> list[str]:
    """Heuristic common handle variants for a base username/name.

    Handles both a plain handle ("jdoe") and a "first last" style input by
    normalizing whitespace into a joined form before applying suffixes.
    """
    base = base.strip()
    normalized = re.sub(r"\s+", "", base)
    joined_dot = re.sub(r"\s+", ".", base)
    joined_us = re.sub(r"\s+", "_", base)

    candidates = [normalized, joined_dot, joined_us]
    for suffix in _SUFFIXES[1:]:
        candidates.append(f"{normalized}{suffix}")

    seen = set()
    variants = []
    for c in candidates:
        c = c.lower()
        if c and c not in seen:
            seen.add(c)
            variants.append(c)
        if len(variants) >= max_variants:
            break
    return variants


def is_valid_username(name: str) -> bool:
    return bool(_USERNAME_RE.fullmatch(name))


def load_sites() -> list[dict]:
    with open(SITES_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _fill_template(obj, username: str):
    if isinstance(obj, str):
        return obj.replace("{}", username)
    if isinstance(obj, dict):
        return {k: _fill_template(v, username) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_fill_template(v, username) for v in obj]
    return obj


async def _check_site(client: httpx.AsyncClient, site: dict, username: str, sem: asyncio.Semaphore) -> SiteResult:
    profile_url = site["url"].format(username)
    check_url = (site.get("check_url") or site["url"]).format(username)
    http_method = site.get("http_method", "GET")

    async with sem:
        try:
            if http_method == "POST":
                body = _fill_template(site["post_body"], username)
                resp = await client.post(check_url, json=body, timeout=REQUEST_TIMEOUT, follow_redirects=True)
            else:
                resp = await client.get(check_url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
        except httpx.RequestError as exc:
            return SiteResult(
                site["name"], profile_url, None, site["category"], site["confidence"], username, error=str(exc)
            )

    # Only an explicit "missing" status counts as not found. A 403, 429 or 5xx
    # means the site refused to answer, which says nothing about the account.
    note = None
    if resp.status_code in site.get("missing_status", [404, 410]):
        exists = False
    elif resp.status_code != 200:
        exists, note = None, f"HTTP {resp.status_code}"
    elif resp.history and _LOGIN_PATH_RE.search(resp.url.path):
        exists, note = None, "redirected to a login page"
    elif site["method"] == "status_code":
        exists = True
    elif site["method"] == "message":
        exists = site["not_found_text"] not in resp.text
    else:
        return SiteResult(
            site["name"], profile_url, None, site["category"], site["confidence"], username, error="unknown method"
        )

    return SiteResult(site["name"], profile_url, exists, site["category"], site["confidence"], username, error=note)


def _control_handle() -> str:
    return "q" + "".join(random.choices(string.ascii_lowercase + string.digits, k=13))


async def _drop_false_positives(client, sites: list[dict], results: list[SiteResult], sem) -> None:
    """Re-ask every site that said "found" about a handle nobody has.

    A site that also "finds" the random handle answers yes to everything, so
    its hits are downgraded to inconclusive.
    """
    hit_names = {r.site for r in results if r.exists}
    to_test = [s for s in sites if s["name"] in hit_names]
    controls = await asyncio.gather(*(_check_site(client, s, _control_handle(), sem) for s in to_test))
    unreliable = {c.site for c in controls if c.exists}
    for r in results:
        if r.exists and r.site in unreliable:
            r.exists, r.error = None, "site reports every username as existing"


async def check_username_async(
    username: str,
    categories: list[str] | None = None,
    check_permutations: bool = False,
) -> UsernameReport:
    sites = load_sites()
    if categories:
        sites = [s for s in sites if s["category"] in categories]

    variants = generate_permutations(username) if check_permutations else [username.strip()]
    variants = [v for v in variants if is_valid_username(v)]
    if not variants:
        raise ValueError("Username may only contain letters, digits, '_', '.' and '-' (max 64 characters).")

    sem = asyncio.Semaphore(MAX_CONCURRENCY)
    headers = {"User-Agent": USER_AGENT}

    async with httpx.AsyncClient(headers=headers) as client:
        results = await asyncio.gather(
            *(_check_site(client, s, v, sem) for v in variants for s in sites)
        )
        await _drop_false_positives(client, sites, results, sem)

    report = UsernameReport(username=username, variants_checked=variants)
    # Keep only the best (first-found) hit per site to avoid duplicate rows
    # when several variants happen to exist on the same platform.
    seen_sites_found = set()
    for r in results:
        if r.exists is None:
            report.inconclusive.append(r)
        elif r.exists:
            if r.site in seen_sites_found:
                continue
            seen_sites_found.add(r.site)
            report.found.append(r)
        else:
            report.not_found.append(r)
    return report


def check_username(
    username: str, categories: list[str] | None = None, check_permutations: bool = False
) -> UsernameReport:
    return asyncio.run(check_username_async(username, categories, check_permutations))
