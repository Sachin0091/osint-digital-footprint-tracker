"""Dark web and leak exposure for an email, username or domain.

This never connects to Tor, criminal forums or leak sites, and never downloads
leaked files. It asks public services that already track them:

  XposedOrNot, Have I Been Pwned   breach names and types of data exposed
  Hudson Rock Cavalier             computers infected by password-stealing malware
  RansomLook                       victims named on ransomware leak sites

Hudson Rock also returns partly masked passwords and logins, IP addresses and
computer names. Those are dropped here and never stored or shown.
"""

import asyncio
import re
from dataclasses import asdict, dataclass, field

import httpx

from core.config import HIBP_API_KEY, REQUEST_TIMEOUT
from core.email_osint import _check_hibp, _check_xposedornot, validate_format
from core.username import is_valid_username

HEADERS = {"User-Agent": "osint-footprint-tracker"}
HUDSON_ROCK = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
TARGET_TYPES = ("email", "username", "domain")


@dataclass
class Exposure:
    source: str
    kind: str  # breach | infostealer | ransomware
    title: str
    date: str
    detail: str
    key: str  # stable id, so monitoring can tell new findings from known ones
    name_only: bool = False  # matched on a name that others may share


@dataclass
class SourceStatus:
    name: str
    ok: bool
    note: str = ""


@dataclass
class LeakReport:
    target_type: str
    target: str
    exposures: list[Exposure] = field(default_factory=list)
    sources: list[SourceStatus] = field(default_factory=list)


def parse_target(target: str, target_type: str | None = None) -> tuple[str, str]:
    """Return (type, normalized target), guessing the type if not given."""
    target = target.strip()
    if not target_type:
        if "@" in target.lstrip("@"):
            target_type = "email"
        else:
            target_type = "domain" if DOMAIN_RE.match(target.lower()) else "username"
    if target_type == "email" and validate_format(target):
        return "email", target.lower()
    if target_type == "domain" and DOMAIN_RE.match(target.lower()):
        return "domain", target.lower().removeprefix("www.")
    if target_type == "username" and is_valid_username(target.removeprefix("@")):
        return "username", target.removeprefix("@")
    if target_type not in TARGET_TYPES:
        raise ValueError(f"Type must be one of: {', '.join(TARGET_TYPES)}")
    raise ValueError(f"That is not a valid {target_type}.")


async def _get_json(client: httpx.AsyncClient, url: str, **params):
    r = await client.get(url, params=params, timeout=REQUEST_TIMEOUT * 3)
    r.raise_for_status()
    return r.json()


async def _xposedornot(_: httpx.AsyncClient, email: str) -> list[Exposure]:
    rows, note = await _check_xposedornot(email)
    if note:
        raise LookupError(note)
    return [
        Exposure("XposedOrNot", "breach", b["name"], b["year"], ", ".join(b["data"]) or "Data types not listed", f"breach:{b['name'].lower()}")
        for b in rows
    ]


async def _hibp_email(_: httpx.AsyncClient, email: str) -> list[Exposure]:
    names, note = await _check_hibp(email)
    if note:
        raise LookupError(note)
    return [Exposure("Have I Been Pwned", "breach", n, "", "Data types not listed", f"breach:{n.lower()}") for n in names]


async def _hibp_domain(client: httpx.AsyncClient, domain: str) -> list[Exposure]:
    rows = await _get_json(client, "https://haveibeenpwned.com/api/v3/breaches", domain=domain)
    return [
        Exposure(
            "Have I Been Pwned", "breach", b["Title"], b["BreachDate"],
            f"{b['PwnCount']:,} accounts: {', '.join(b['DataClasses'])}", f"breach:{b['Name'].lower()}",
        )
        for b in rows
    ]


async def _infostealer_person(client: httpx.AsyncClient, target: str, kind: str) -> list[Exposure]:
    data = await _get_json(client, f"{HUDSON_ROCK}/search-by-{kind}", **{kind: target})
    found = {}
    for s in data["stealers"]:
        date = (s.get("date_compromised") or "")[:10]
        family = s.get("stealer_family") or "Unknown"
        saved = (s.get("total_user_services") or 0) + (s.get("total_corporate_services") or 0)
        key = f"stealer:{family.lower()}:{date}"
        found[key] = Exposure(
            "Hudson Rock", "infostealer", f"{family} malware log", date,
            f"An infected computer had logins saved for {saved:,} service(s)", key, name_only=kind == "username",
        )
    return list(found.values())


async def _infostealer_email(client, email):
    return await _infostealer_person(client, email, "email")


async def _infostealer_username(client, username):
    return await _infostealer_person(client, username, "username")


async def _infostealer_domain(client: httpx.AsyncClient, domain: str) -> list[Exposure]:
    data = await _get_json(client, f"{HUDSON_ROCK}/search-by-domain", domain=domain)
    found = []
    for who, count, last in (
        ("employee", data["employees"], data.get("last_employee_compromised")),
        ("customer", data["users"], data.get("last_user_compromised")),
    ):
        if count:
            date = (last or "")[:10]
            found.append(Exposure(
                "Hudson Rock", "infostealer", f"{count:,} infected {who} computer(s)", date,
                f"Password-stealing malware captured {who} logins for this domain. The date is the latest infection",
                f"stealer:{who}:{date}",
            ))
    return found


async def _ransomware(client: httpx.AsyncClient, domain: str) -> list[Exposure]:
    # The search is a plain text match, so keep only posts that name the domain,
    # or whose title contains the organization's name as a whole word.
    name = domain.split(".")[0]
    names_domain = re.compile(rf"(?<![\w.-]){re.escape(domain)}(?![\w-]|\.\w)", re.I)
    has_name = re.compile(rf"(?<!\w){re.escape(name)}(?!\w)", re.I)
    queries = [domain] + ([name] if len(name) >= 4 else [])
    results = await asyncio.gather(*(_get_json(client, "https://www.ransomlook.io/api/search", q=q) for q in queries))
    found = {}
    for post in (p for r in results for p in r["posts"]):
        title, group = post["post_title"], post["group_name"]
        exact = bool(names_domain.search(f"{title} {post.get('description') or ''}"))
        if not exact and not has_name.search(title):
            continue
        key = f"ransomware:{group}:{title}".lower()
        found[key] = Exposure(
            "RansomLook", "ransomware", title, (post.get("discovered") or "")[:10],
            f"Listed by the group \"{group}\". This is the group's own claim", key, name_only=not exact,
        )
    return list(found.values())


SOURCES = {
    "email": {"XposedOrNot": _xposedornot, "Have I Been Pwned": _hibp_email, "Hudson Rock": _infostealer_email},
    "username": {"Hudson Rock": _infostealer_username},
    "domain": {"Have I Been Pwned": _hibp_domain, "Hudson Rock": _infostealer_domain, "RansomLook": _ransomware},
}


async def _ask(name, lookup, client, target) -> tuple[SourceStatus, list[Exposure]]:
    try:
        return SourceStatus(name, True), await lookup(client, target)
    except LookupError as exc:
        # KeyError is a LookupError too: the service changed its answer format.
        note = "Unexpected answer format" if isinstance(exc, KeyError) else str(exc)
    except httpx.HTTPStatusError as exc:
        note = f"Returned status {exc.response.status_code}"
    except (httpx.HTTPError, ValueError, TypeError, AttributeError) as exc:
        note = f"Lookup failed: {type(exc).__name__}"
    return SourceStatus(name, False, note), []


async def check_leaks_async(target: str, target_type: str | None = None, only: set[str] | None = None) -> LeakReport:
    target_type, target = parse_target(target, target_type)
    sources = {n: f for n, f in SOURCES[target_type].items() if only is None or n in only}
    if target_type == "email" and not HIBP_API_KEY:
        sources.pop("Have I Been Pwned", None)

    async with httpx.AsyncClient(headers=HEADERS) as client:
        answers = await asyncio.gather(*(_ask(n, f, client, target) for n, f in sources.items()))

    report = LeakReport(target_type, target)
    seen = set()
    for status, exposures in answers:
        report.sources.append(status)
        for e in exposures:
            if e.key not in seen:
                seen.add(e.key)
                report.exposures.append(e)
    report.exposures.sort(key=lambda e: e.date, reverse=True)
    return report


def check_leaks(target: str, target_type: str | None = None) -> LeakReport:
    return asyncio.run(check_leaks_async(target, target_type))


def leak_report_to_dict(report: LeakReport) -> dict:
    return asdict(report)
