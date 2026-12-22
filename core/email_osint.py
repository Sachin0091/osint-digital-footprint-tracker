"""Email OSINT: format/deliverability validation, breach exposure, and
registered-account checks (holehe-style) against a handful of providers
that expose a public "does this account exist" signal via their signup or
password-reset flow. Each provider check is independent and best-effort;
providers can change these endpoints at any time.
"""

import asyncio
import re
from dataclasses import dataclass, field
from urllib.parse import quote

import dns.resolver
import httpx

from core.config import HIBP_API_KEY, HUNTER_API_KEY, REQUEST_TIMEOUT, USER_AGENT

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


@dataclass
class ProviderResult:
    provider: str
    exists: bool | None  # None = inconclusive
    note: str = ""


@dataclass
class EmailReport:
    email: str
    valid_format: bool = False
    has_mx: bool | None = None
    mx_hosts: list[str] = field(default_factory=list)
    breaches: list[str] = field(default_factory=list)
    breach_details: list[dict] = field(default_factory=list)  # name, year, data types
    breach_check_note: str = ""
    providers: list[ProviderResult] = field(default_factory=list)
    enrichment: dict | None = None
    enrichment_note: str = ""


def validate_format(email: str) -> bool:
    return bool(EMAIL_RE.match(email))


def check_mx(email: str) -> tuple[bool | None, list[str]]:
    domain = email.rsplit("@", 1)[-1]
    try:
        answers = dns.resolver.resolve(domain, "MX", lifetime=REQUEST_TIMEOUT)
        return True, sorted(str(r.exchange).rstrip(".") for r in answers)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False, []
    except Exception:
        return None, []


async def _check_firefox(client: httpx.AsyncClient, email: str) -> ProviderResult:
    try:
        r = await client.post(
            "https://api.accounts.firefox.com/v1/account/status",
            json={"email": email},
            timeout=REQUEST_TIMEOUT,
        )
        data = r.json()
        return ProviderResult("Firefox Account", data.get("exists"))
    except Exception as exc:
        return ProviderResult("Firefox Account", None, str(exc))


async def _check_microsoft(client: httpx.AsyncClient, email: str) -> ProviderResult:
    try:
        r = await client.post(
            "https://login.microsoftonline.com/common/GetCredentialType",
            json={"Username": email},
            timeout=REQUEST_TIMEOUT,
        )
        data = r.json()
        # IfExistsResult == 0 means the account exists on Microsoft/Office 365.
        exists = data.get("IfExistsResult") == 0
        return ProviderResult("Microsoft / Office 365", exists)
    except Exception as exc:
        return ProviderResult("Microsoft / Office 365", None, str(exc))


async def _check_github(client: httpx.AsyncClient, email: str) -> ProviderResult:
    # GitHub's signup_check/email endpoint is now behind DataDome anti-bot
    # protection (verified: it 403s the signup page itself, no CSRF token
    # is ever exposed to script it). Bypassing that would be bot-detection
    # evasion, which this project won't do — so this check is disabled
    # rather than silently reporting a false "not registered".
    return ProviderResult("GitHub", None, "Endpoint now blocked by anti-bot protection (DataDome); disabled.")


async def _check_spotify(client: httpx.AsyncClient, email: str) -> ProviderResult:
    try:
        r = await client.get(
            "https://spclient.wg.spotify.com/signup/public/v1/account",
            params={"validate": "1", "email": email},
            timeout=REQUEST_TIMEOUT,
        )
        data = r.json()
        exists = "email" in data.get("errors", {})
        return ProviderResult("Spotify", exists)
    except Exception as exc:
        return ProviderResult("Spotify", None, str(exc))


async def _check_duolingo(client: httpx.AsyncClient, email: str) -> ProviderResult:
    try:
        r = await client.get(
            "https://www.duolingo.com/2017-06-30/users",
            params={"email": email},
            timeout=REQUEST_TIMEOUT,
        )
        data = r.json()
        exists = bool(data.get("users"))
        return ProviderResult("Duolingo", exists)
    except Exception as exc:
        return ProviderResult("Duolingo", None, str(exc))


async def _check_providers(email: str) -> list[ProviderResult]:
    headers = {"User-Agent": USER_AGENT}
    async with httpx.AsyncClient(headers=headers) as client:
        return await asyncio.gather(
            _check_firefox(client, email),
            _check_microsoft(client, email),
            _check_github(client, email),
            _check_duolingo(client, email),
            _check_spotify(client, email),
        )


async def _check_xposedornot(email: str) -> tuple[list[dict], str]:
    """Free breach lookup, no key. Returns breach names and the *types* of data
    exposed; the service never returns leaked passwords or records."""
    try:
        async with httpx.AsyncClient(headers={"User-Agent": USER_AGENT}) as client:
            r = await client.get(
                "https://api.xposedornot.com/v1/breach-analytics",
                params={"email": email},
                timeout=REQUEST_TIMEOUT * 2,
            )
        if r.status_code == 404:
            return [], ""
        if r.status_code != 200:
            return [], f"XposedOrNot returned status {r.status_code}"
        rows = (r.json().get("ExposedBreaches") or {}).get("breaches_details") or []
        return [
            {
                "name": b["breach"],
                "year": str(b.get("xposed_date") or ""),
                "data": [t.strip() for t in (b.get("xposed_data") or "").split(";") if t.strip()],
            }
            for b in rows
        ], ""
    except Exception as exc:
        return [], f"XposedOrNot lookup failed: {type(exc).__name__}"


async def _check_hibp(email: str) -> tuple[list[str], str]:
    if not HIBP_API_KEY:
        return [], ""
    headers = {"hibp-api-key": HIBP_API_KEY, "User-Agent": USER_AGENT}
    try:
        async with httpx.AsyncClient(headers=headers) as client:
            r = await client.get(
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email, safe='')}",
                timeout=REQUEST_TIMEOUT,
            )
        if r.status_code == 404:
            return [], ""
        if r.status_code == 200:
            return [b["Name"] for b in r.json()], ""
        return [], f"HIBP returned status {r.status_code}"
    except Exception as exc:
        return [], f"HIBP lookup failed: {exc}"


async def _check_breaches(email: str) -> tuple[list[dict], str]:
    (details, xon_note), (hibp_names, hibp_note) = await asyncio.gather(
        _check_xposedornot(email), _check_hibp(email)
    )
    known = {d["name"].lower() for d in details}
    details = details + [{"name": n, "year": "", "data": []} for n in hibp_names if n.lower() not in known]
    note = "; ".join(filter(None, [xon_note, hibp_note]))
    return details, note or ("" if details else "No breaches found.")


async def _check_enrichment(email: str) -> tuple[dict | None, str]:
    """Optional paid enrichment slot. Disabled by default (fully free tool);
    if you supply your own HUNTER_API_KEY, this calls Hunter.io's Email
    Verifier (free tier: 25/month, no card) for deliverability signals.
    This is the template to follow for plugging in any other paid provider
    you might legitimately have access to — nothing here is scraped.
    """
    if not HUNTER_API_KEY:
        return None, "Skipped: no HUNTER_API_KEY set (optional, free tier available at hunter.io)."
    try:
        async with httpx.AsyncClient() as client:
            r = await client.get(
                "https://api.hunter.io/v2/email-verifier",
                params={"email": email, "api_key": HUNTER_API_KEY},
                timeout=REQUEST_TIMEOUT,
            )
        if r.status_code != 200:
            return None, f"Hunter.io returned status {r.status_code}"
        data = r.json().get("data", {})
        return {
            "status": data.get("status"),
            "score": data.get("score"),
            "disposable": data.get("disposable"),
            "webmail": data.get("webmail"),
            "gibberish": data.get("gibberish"),
        }, ""
    except Exception as exc:
        return None, f"Hunter.io lookup failed: {exc}"


async def check_email_async(email: str) -> EmailReport:
    report = EmailReport(email=email)
    report.valid_format = validate_format(email)
    if not report.valid_format:
        return report

    (
        (report.has_mx, report.mx_hosts),
        (report.breach_details, report.breach_check_note),
        report.providers,
        (report.enrichment, report.enrichment_note),
    ) = await asyncio.gather(
        asyncio.to_thread(check_mx, email),
        _check_breaches(email),
        _check_providers(email),
        _check_enrichment(email),
    )
    report.breaches = [b["name"] for b in report.breach_details]
    return report


def check_email(email: str) -> EmailReport:
    return asyncio.run(check_email_async(email))
