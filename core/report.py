"""Export a ProfileReport to JSON or a formatted PDF."""

import json
from pathlib import Path

from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from core.aggregator import ProfileReport, profile_to_dict


def save_json(profile: ProfileReport, output_path: str) -> None:
    Path(output_path).write_text(json.dumps(profile_to_dict(profile), indent=2, default=str))


def _table(rows: list[list[str]]) -> Table:
    body = getSampleStyleSheet()["BodyText"]
    body.fontSize, body.leading = 8, 10
    # Paragraph cells wrap; plain strings run off the page.
    rows = [rows[0]] + [[Paragraph(escape(str(c)), body) for c in row] for row in rows[1:]]
    t = Table(rows, colWidths=[4 * cm, 12 * cm])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2b2b2b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    return t


def _action_rows(actions) -> list[list[str]]:
    return [["Priority", "Action"]] + [[a.severity, f"{a.title}. {a.detail}"] for a in actions]


def _username_rows(username) -> list[list[str]]:
    rows = [["Site", "Status"]]
    rows += [[r.site, f"FOUND — {r.url}"] for r in username.found]
    rows += [[r.site, "inconclusive"] for r in username.inconclusive]
    return rows


def _email_rows(email) -> list[list[str]]:
    rows = [
        ["Field", "Value"],
        ["Valid format", str(email.valid_format)],
        ["Has MX record", str(email.has_mx)],
        ["Breaches", ", ".join(email.breaches) or "none / not checked"],
    ]
    for p in email.providers:
        if p.exists is None:
            status = "inconclusive"
        else:
            status = "registered" if p.exists else "not registered"
        rows.append([p.provider, status])
    return rows


def _leak_rows(leaks) -> list[list[str]]:
    rows = [["Target", "Result"]]
    for r in leaks:
        for e in r.exposures:
            note = " (name match only)" if e.name_only else ""
            rows.append([r.target, f"{e.title}, {e.date}. {e.detail}{note}"])
        failed = [s for s in r.sources if not s.ok]
        for s in failed:
            rows.append([r.target, f"{s.name}: {s.note}"])
        if not r.exposures and not failed:
            rows.append([r.target, "none found"])
    return rows


def _link_rows(links) -> list[list[str]]:
    rows = [["From", "To"]]
    for link in links:
        note = " (verified)" if link.verified else ""
        rows.append([f"{link.from_site}: {link.from_handle}", link.url + note])
    return rows


def _phone_rows(phone) -> list[list[str]]:
    return [
        ["Field", "Value"],
        ["Valid", str(phone.valid)],
        ["E.164", phone.e164],
        ["Region", phone.region],
        ["Carrier", phone.carrier_name],
        ["Line type", phone.line_type],
    ]


def _image_rows(image) -> list[list[str]]:
    return [
        ["Field", "Value"],
        ["Has GPS", str(image.has_gps)],
        ["Coordinates", f"{image.latitude}, {image.longitude}" if image.has_gps else "n/a"],
        ["Camera", f"{image.camera_make} {image.camera_model}"],
        ["Captured", image.datetime_original],
    ]


def _sections(profile: ProfileReport) -> list[tuple[str, list[list[str]]]]:
    """A heading and table rows for each part of the report that has data."""
    sections = []
    if profile.actions:
        sections.append(("What to fix first", _action_rows(profile.actions)))
    if profile.username:
        sections.append((f"Username: {profile.username.username}", _username_rows(profile.username)))
    if profile.email:
        sections.append((f"Email: {profile.email.email}", _email_rows(profile.email)))
    if profile.leaks:
        sections.append(("Password-stealing malware logs", _leak_rows(profile.leaks)))
    if profile.links and profile.links.links:
        sections.append(("Links published on profiles", _link_rows(profile.links.links)))
    if profile.phone:
        sections.append((f"Phone: {profile.phone.raw_input}", _phone_rows(profile.phone)))
    if profile.image:
        sections.append((f"Image: {profile.image.filename}", _image_rows(profile.image)))
    return sections


def save_pdf(profile: ProfileReport, output_path: str) -> None:
    styles = getSampleStyleSheet()
    story = [
        Paragraph("OSINT Digital Footprint Report", styles["Title"]),
        Paragraph(f"Generated: {profile.generated_at}", styles["Normal"]),
        Spacer(1, 0.5 * cm),
    ]
    for heading, rows in _sections(profile):
        story.append(Paragraph(escape(heading), styles["Heading2"]))
        story.append(_table(rows))
        story.append(Spacer(1, 0.5 * cm))
    SimpleDocTemplate(output_path, pagesize=A4).build(story)
