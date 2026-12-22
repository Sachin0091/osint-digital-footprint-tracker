"""Follow the links people publish on their own profiles.

A matching username is weak evidence: "alex" on two sites is usually two
people. A profile that links to another profile is much stronger, so this
module reads the public, documented profile API of a few platforms, collects
the outbound links the owner chose to publish, and maps them back to the sites
we know about.

What it deliberately does not collect: when a profile publishes a location,
employer, email address or real name, only the *kind* of data is recorded
("location"), never the value. That is all an exposure audit needs, and it
keeps the tool from assembling a dossier on whoever is typed into it.
"""

import asyncio
import hashlib
import html
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

from core.config import REQUEST_TIMEOUT, USER_AGENT
from core.username import is_valid_username, load_sites

MAX_DEPTH = 2
MAX_PROFILES = 25

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
_HOST_ALIASES = {"twitter.com": "x.com", "mobile.twitter.com": "x.com", "m.facebook.com": "facebook.com"}
_RESERVED_HANDLES = {"about", "login", "signup", "share", "intent", "home", "search", "help", "explore", "settings"}


@dataclass
class ProfileDetail:
    site: str
    handle: str
    url: str
    created: str = ""
    exposes: list[str] = field(default_factory=list)  # kinds of data only, never values
    links: list[str] = field(default_factory=list)
    verified_links: list[str] = field(default_factory=list)  # platform-verified by proof or rel=me


@dataclass
class AccountLink:
    from_site: str
    from_handle: str
    url: str
    to_site: str = ""  # empty when the link is a personal website or unknown site
    to_handle: str = ""
    verified: bool = False


@dataclass
class LinkReport:
    details: list[ProfileDetail] = field(default_factory=list)
    links: list[AccountLink] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


# --- URL -> (site, handle) -------------------------------------------------


def clean_url(raw: str) -> str:
    """Return a normalized http(s) URL, or "" if it isn't one."""
    raw = html.unescape(raw or "").strip().rstrip(".,;")
    if raw and "://" not in raw and re.match(r"^[\w-]+(\.[\w-]+)+(/|$)", raw):
        raw = f"https://{raw}"
    try:
        parts = urlsplit(raw)
        host = parts.hostname or ""
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https") or "." not in host or parts.username:
        return ""
    return raw


def _comparable(url: str) -> str:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().removeprefix("www.")
    host = _HOST_ALIASES.get(host, host)
    query = f"?{parts.query}" if host == "news.ycombinator.com" and parts.query else ""
    return f"{host}{parts.path.rstrip('/')}{query}"


def _build_patterns() -> list[tuple[re.Pattern, str]]:
    patterns = []
    for site in load_sites():
        template = _comparable(site["url"].replace("{}", "zzhandlezz"))
        pattern = re.escape(template).replace("zzhandlezz", r"([A-Za-z0-9_.\-]+)")
        patterns.append((re.compile(pattern, re.I), site["name"]))
    return patterns


_patterns: list[tuple[re.Pattern, str]] | None = None


def identify(url: str) -> tuple[str, str]:
    """Map a profile URL to (site name, handle); ("", "") when unknown."""
    global _patterns
    if _patterns is None:
        _patterns = _build_patterns()
    comparable = _comparable(url)
    for pattern, name in _patterns:
        m = pattern.fullmatch(comparable)
        if m and m.group(1).lower() not in _RESERVED_HANDLES | {"www"}:
            return name, m.group(1)
    return "", ""


# --- One reader per platform ------------------------------------------------


def _exposed(**fields) -> list[str]:
    return [name.replace("_", " ") for name, value in fields.items() if value]


def _urls_in(text: str | None) -> list[str]:
    return _URL_RE.findall(html.unescape(text or ""))


async def _json(client: httpx.AsyncClient, url: str, **kwargs):
    r = await client.get(url, timeout=REQUEST_TIMEOUT, **kwargs)
    if r.status_code in (404, 410):
        return None
    r.raise_for_status()
    return r.json()


async def _github(client, handle):
    d = await _json(client, f"https://api.github.com/users/{handle}")
    if not d:
        return None
    links = [d.get("blog"), *_urls_in(d.get("bio"))]
    if d.get("twitter_username"):
        links.append(f"https://x.com/{d['twitter_username']}")
    links += [s.get("url") for s in await _json(client, f"https://api.github.com/users/{handle}/social_accounts") or []]
    return ProfileDetail(
        "GitHub", handle, f"https://github.com/{handle}", (d.get("created_at") or "")[:10],
        _exposed(name=d.get("name"), email=d.get("email"), location=d.get("location"), employer=d.get("company")),
        links,
    )


async def _codeberg(client, handle):
    d = await _json(client, f"https://codeberg.org/api/v1/users/{handle}")
    if not d:
        return None
    email = d.get("email") or ""
    return ProfileDetail(
        "Codeberg", handle, f"https://codeberg.org/{handle}", (d.get("created") or "")[:10],
        _exposed(name=d.get("full_name"), email=email and "noreply" not in email, location=d.get("location")),
        [d.get("website"), *_urls_in(d.get("description"))],
    )


async def _bluesky(client, handle):
    actor = handle if "." in handle else f"{handle}.bsky.social"
    d = await _json(client, "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile", params={"actor": actor})
    if not d:
        return None
    return ProfileDetail(
        "Bluesky", handle, f"https://bsky.app/profile/{actor}", (d.get("createdAt") or "")[:10],
        _exposed(name=d.get("displayName")), _urls_in(d.get("description")),
    )


async def _mastodon(client, handle):
    d = await _json(client, "https://mastodon.social/api/v1/accounts/lookup", params={"acct": handle})
    if not d:
        return None
    links, verified = _urls_in(d.get("note")), []
    for f in d.get("fields") or []:
        found = _urls_in(f.get("value"))
        links += found
        if f.get("verified_at"):
            verified += found
    return ProfileDetail(
        "Mastodon (mastodon.social)", handle, f"https://mastodon.social/@{handle}", (d.get("created_at") or "")[:10],
        _exposed(name=d.get("display_name")), links, verified,
    )


async def _keybase(client, handle):
    d = await _json(
        client, "https://keybase.io/_/api/1.0/user/lookup.json",
        params={"usernames": handle, "fields": "basics,profile,proofs_summary"},
    )
    them = ((d or {}).get("them") or [None])[0]
    if not them:
        return None
    info = them.get("profile") or {}
    proofs = [
        proof["service_url"]
        for group in ((them.get("proofs_summary") or {}).get("by_presentation_group") or {}).values()
        for proof in group
        if proof.get("state") == 1 and proof.get("service_url")
    ]
    created = (them.get("basics") or {}).get("ctime")
    return ProfileDetail(
        "Keybase", handle, f"https://keybase.io/{handle}", _day(created),
        _exposed(name=info.get("full_name"), location=info.get("location")),
        [*proofs, *_urls_in(info.get("bio"))], proofs,
    )


async def _hackernews(client, handle):
    d = await _json(client, f"https://hacker-news.firebaseio.com/v0/user/{handle}.json")
    if not d:
        return None
    return ProfileDetail(
        "HackerNews", handle, f"https://news.ycombinator.com/user?id={handle}", _day(d.get("created")),
        [], _urls_in(d.get("about")),
    )


async def _devto(client, handle):
    d = await _json(client, "https://dev.to/api/users/by_username", params={"url": handle})
    if not d:
        return None
    links = [d.get("website_url"), *_urls_in(d.get("summary"))]
    if d.get("twitter_username"):
        links.append(f"https://x.com/{d['twitter_username']}")
    if d.get("github_username"):
        links.append(f"https://github.com/{d['github_username']}")
    return ProfileDetail(
        "DEV Community", handle, f"https://dev.to/{handle}", "",
        _exposed(name=d.get("name"), location=d.get("location")), links,
    )


async def _dockerhub(client, handle):
    d = await _json(client, f"https://hub.docker.com/v2/users/{handle}/", follow_redirects=True)
    if not d:
        return None
    return ProfileDetail(
        "Docker Hub", handle, f"https://hub.docker.com/u/{handle}", (d.get("date_joined") or "")[:10],
        _exposed(name=d.get("full_name"), location=d.get("location"), employer=d.get("company")),
        [d.get("profile_url")],
    )


async def _lichess(client, handle):
    d = await _json(client, f"https://lichess.org/api/user/{handle}")
    if not d or d.get("disabled"):
        return None
    info = d.get("profile") or {}
    return ProfileDetail(
        "Lichess", handle, f"https://lichess.org/@/{handle}", _day((d.get("createdAt") or 0) / 1000),
        _exposed(name=info.get("realName") or info.get("firstName"), location=info.get("location")),
        _urls_in(f"{info.get('links', '')} {info.get('bio', '')}"),
    )


READERS = {
    "GitHub": _github,
    "Codeberg": _codeberg,
    "Bluesky": _bluesky,
    "Mastodon (mastodon.social)": _mastodon,
    "Keybase": _keybase,
    "HackerNews": _hackernews,
    "DEV Community": _devto,
    "Docker Hub": _dockerhub,
    "Lichess": _lichess,
}


def _day(epoch) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).date().isoformat() if epoch else ""


async def _gravatar(client: httpx.AsyncClient, email: str) -> ProfileDetail | None:
    """Gravatar profiles are public and keyed by a hash of the email address."""
    digest = hashlib.sha256(email.strip().lower().encode()).hexdigest()
    d = await _json(client, f"https://api.gravatar.com/v3/profiles/{digest}")
    if not d:
        return None
    links = [a.get("url") for a in d.get("verified_accounts") or [] if not a.get("is_hidden")]
    return ProfileDetail(
        "Gravatar", email, d.get("profile_url") or "https://gravatar.com/", "",
        _exposed(
            name=d.get("display_name"), photo=d.get("avatar_url"), location=d.get("location"),
            employer=d.get("company"), job_title=d.get("job_title"),
        ),
        links, links,
    )


# --- Crawl ------------------------------------------------------------------


async def _read(client, site: str, handle: str, report: LinkReport) -> ProfileDetail | None:
    try:
        reader = _gravatar(client, handle) if site == "Gravatar" else READERS[site](client, handle)
        return await reader
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as exc:
        report.notes.append(f"{site}: profile could not be read ({type(exc).__name__}).")
        return None


async def trace_links_async(accounts: list[tuple[str, str]], email: str | None = None) -> LinkReport:
    """Read each account's public profile and follow links to supported sites."""
    report = LinkReport()
    queue = [("Gravatar", email)] if email else []
    queue += [(s, h) for s, h in accounts if s in READERS and is_valid_username(h)]
    seen = {(s, h.lower()) for s, h in queue}

    async with httpx.AsyncClient(headers={"User-Agent": USER_AGENT}) as client:
        for _ in range(MAX_DEPTH + 1):
            batch = queue[: MAX_PROFILES - len(report.details)]
            if not batch:
                break
            details = await asyncio.gather(*(_read(client, s, h, report) for s, h in batch))
            queue = []
            for detail in filter(None, details):
                verified = {clean_url(u) for u in detail.verified_links}
                detail.links = list(dict.fromkeys(u for u in map(clean_url, detail.links) if u))
                detail.verified_links = [u for u in detail.links if u in verified]
                report.details.append(detail)
                emitted = set()
                for url in detail.links:
                    site, handle = identify(url)
                    key = (site, handle.lower())
                    if site == detail.site:
                        continue  # itself, or an @mention of somebody else
                    if site and key in emitted:
                        continue  # same account listed twice (e.g. twitter.com and x.com)
                    emitted.add(key)
                    report.links.append(
                        AccountLink(detail.site, detail.handle, url, site, handle, url in verified)
                    )
                    if site in READERS and key not in seen and is_valid_username(handle):
                        seen.add(key)
                        queue.append((site, handle))
    return report
