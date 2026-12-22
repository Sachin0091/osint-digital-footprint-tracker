"""Combines the individual OSINT modules into a single target profile."""

import asyncio
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from core.advice import Action, build_actions
from core.email_osint import EmailReport, check_email_async
from core.image_osint import ImageReport, analyze_image
from core.leaks import LeakReport, check_leaks_async
from core.phone_osint import PhoneReport, check_phone
from core.profiles import LinkReport, trace_links_async
from core.username import UsernameReport, check_username_async


@dataclass
class ProfileReport:
    generated_at: str
    username: UsernameReport | None = None
    email: EmailReport | None = None
    phone: PhoneReport | None = None
    image: ImageReport | None = None
    links: LinkReport | None = None
    leaks: list[LeakReport] = field(default_factory=list)  # infostealer logs
    actions: list[Action] = field(default_factory=list)
    summary: dict = field(default_factory=dict)


def _summarize(profile: ProfileReport) -> dict:
    summary = {}
    if profile.username:
        summary["username_hits"] = len(profile.username.found)
        summary["username_checked"] = (
            len(profile.username.found) + len(profile.username.not_found) + len(profile.username.inconclusive)
        )
    if profile.email:
        summary["email_valid"] = profile.email.valid_format
        summary["email_breaches"] = len(profile.email.breaches)
        summary["email_provider_hits"] = sum(1 for p in profile.email.providers if p.exists)
    if profile.links:
        summary["profiles_read"] = len(profile.links.details)
        summary["self_published_links"] = len(profile.links.links)
    if profile.leaks:
        summary["infostealer_hits"] = sum(len(r.exposures) for r in profile.leaks)
    if profile.phone:
        summary["phone_valid"] = profile.phone.valid
        summary["phone_carrier"] = profile.phone.carrier_name
    if profile.image:
        summary["image_has_gps"] = profile.image.has_gps
    return summary


async def build_profile_async(
    username: str | None = None,
    email: str | None = None,
    phone: str | None = None,
    image_path: str | None = None,
    default_region: str = "US",
) -> ProfileReport:
    tasks = {}
    if username:
        tasks["username"] = check_username_async(username)
    if email:
        tasks["email"] = check_email_async(email)

    results = {}
    if tasks:
        values = await asyncio.gather(*tasks.values())
        results = dict(zip(tasks.keys(), values))

    profile = ProfileReport(
        generated_at=datetime.now(timezone.utc).isoformat(),
        username=results.get("username"),
        email=results.get("email"),
        phone=check_phone(phone, default_region) if phone else None,
        image=analyze_image(image_path) if image_path else None,
    )
    email_ok = profile.email is not None and profile.email.valid_format
    if profile.username or email_ok:
        accounts = [(r.site, r.variant) for r in profile.username.found] if profile.username else []
        targets = [("email", email)] if email_ok else []
        if profile.username:
            targets.append(("username", username))
        profile.links, *profile.leaks = await asyncio.gather(
            trace_links_async(accounts, email if email_ok else None),
            # Breaches are already in the email report, so ask only for malware logs.
            *(check_leaks_async(value, kind, only={"Hudson Rock"}) for kind, value in targets),
        )
    profile.actions = build_actions(profile)
    profile.summary = _summarize(profile)
    return profile


def build_profile(
    username: str | None = None,
    email: str | None = None,
    phone: str | None = None,
    image_path: str | None = None,
    default_region: str = "US",
) -> ProfileReport:
    return asyncio.run(build_profile_async(username, email, phone, image_path, default_region))


def profile_to_dict(profile: ProfileReport) -> dict:
    return asdict(profile)
