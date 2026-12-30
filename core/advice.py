"""Turn findings into a short, ordered list of things to fix."""

from dataclasses import dataclass

_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class Action:
    severity: str  # high | medium | low
    title: str
    detail: str


def build_actions(profile) -> list[Action]:
    actions = []
    if profile.email and profile.email.breaches:
        with_password = [b["name"] for b in profile.email.breach_details if "Passwords" in b["data"]]
        if with_password:
            actions.append(Action(
                "high", f"Change passwords exposed in {len(with_password)} breach(es)",
                f"Affected: {', '.join(with_password[:10])}{' and more' if len(with_password) > 10 else ''}. "
                "Change them anywhere they were reused and turn on two-factor authentication.",
            ))
        actions.append(Action(
            "medium", f"Expect phishing: this email is in {len(profile.email.breaches)} known breach(es)",
            "Use a separate address or alias for important accounts.",
        ))
    for report in profile.leaks:
        if not report.exposures:
            continue
        latest = report.exposures[0].date or "an unknown date"
        if report.target_type == "email":
            actions.append(Action(
                "high", "This email appears in password-stealing malware logs",
                f"Latest log: {latest}. Scan or reinstall the infected computer first. Then, from a clean device, "
                "sign out all sessions, change every password saved in its browser and turn on two-factor authentication.",
            ))
        else:
            actions.append(Action(
                "medium", f"The handle @{report.target} appears in password-stealing malware logs",
                f"Latest log: {latest}. Others may use the same handle. If a computer of yours could be the one, "
                "scan it, then change the passwords saved in its browser.",
            ))
    if profile.image and profile.image.has_gps:
        actions.append(Action(
            "high", "Strip GPS coordinates from the photo",
            "The file contains the exact place it was taken. Remove location data before sharing it.",
        ))
    if profile.links:
        for kind, severity in (("email", "medium"), ("location", "medium"), ("employer", "low"), ("job title", "low")):
            sites = sorted({d.site for d in profile.links.details if kind in d.exposes})
            if sites:
                actions.append(Action(
                    severity, f"{kind.capitalize()} is public on {', '.join(sites)}",
                    "If this is your account, remove it unless you need it there.",
                ))
    if profile.username and len(profile.username.found) >= 5:
        actions.append(Action(
            "low", f"The same handle appears on {len(profile.username.found)} sites",
            "A reused handle makes accounts easy to connect. Delete ones you no longer use.",
        ))
    return sorted(actions, key=lambda a: _ORDER[a.severity])
