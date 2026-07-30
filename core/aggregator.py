"""Combines the individual OSINT modules into a single target profile."""

import asyncio
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from core.email_osint import EmailReport, check_email_async
from core.image_osint import ImageReport, analyze_image
from core.phone_osint import PhoneReport, check_phone
from core.username import UsernameReport, check_username_async


@dataclass
class ProfileReport:
    generated_at: str
    username: UsernameReport | None = None
    email: EmailReport | None = None
    phone: PhoneReport | None = None
    image: ImageReport | None = None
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
