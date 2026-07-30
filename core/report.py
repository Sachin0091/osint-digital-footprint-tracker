"""Export a ProfileReport to JSON or a formatted PDF."""

import json
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from core.aggregator import ProfileReport, profile_to_dict


def save_json(profile: ProfileReport, output_path: str) -> None:
    Path(output_path).write_text(json.dumps(profile_to_dict(profile), indent=2, default=str))


def _table(rows: list[list[str]]) -> Table:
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


def save_pdf(profile: ProfileReport, output_path: str) -> None:
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(output_path, pagesize=A4)
    story = [
        Paragraph("OSINT Digital Footprint Report", styles["Title"]),
        Paragraph(f"Generated: {profile.generated_at}", styles["Normal"]),
        Spacer(1, 0.5 * cm),
    ]

    if profile.username:
        story.append(Paragraph(f"Username: {profile.username.username}", styles["Heading2"]))
        rows = [["Site", "Status"]]
        for r in profile.username.found:
            rows.append([r.site, f"FOUND — {r.url}"])
        for r in profile.username.inconclusive:
            rows.append([r.site, "inconclusive"])
        story.append(_table(rows))
        story.append(Spacer(1, 0.5 * cm))

    if profile.email:
        story.append(Paragraph(f"Email: {profile.email.email}", styles["Heading2"]))
        rows = [
            ["Valid format", str(profile.email.valid_format)],
            ["Has MX record", str(profile.email.has_mx)],
            ["Breaches", ", ".join(profile.email.breaches) or "none / not checked"],
        ]
        for p in profile.email.providers:
            rows.append([p.provider, "registered" if p.exists else ("inconclusive" if p.exists is None else "not registered")])
        story.append(_table(rows))
        story.append(Spacer(1, 0.5 * cm))

    if profile.phone:
        story.append(Paragraph(f"Phone: {profile.phone.raw_input}", styles["Heading2"]))
        rows = [
            ["Valid", str(profile.phone.valid)],
            ["E.164", profile.phone.e164],
            ["Region", profile.phone.region],
            ["Carrier", profile.phone.carrier_name],
            ["Line type", profile.phone.line_type],
        ]
        story.append(_table(rows))
        story.append(Spacer(1, 0.5 * cm))

    if profile.image:
        story.append(Paragraph(f"Image: {profile.image.filename}", styles["Heading2"]))
        rows = [
            ["Has GPS", str(profile.image.has_gps)],
            ["Coordinates", f"{profile.image.latitude}, {profile.image.longitude}" if profile.image.has_gps else "n/a"],
            ["Camera", f"{profile.image.camera_make} {profile.image.camera_model}"],
            ["Captured", profile.image.datetime_original],
        ]
        story.append(_table(rows))

    doc.build(story)
