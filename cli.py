"""OSINT Digital Footprint Tracker — CLI.

Usage examples:
    python cli.py username johndoe
    python cli.py email jdoe@example.com
    python cli.py phone "+1 202-555-0143"
    python cli.py image photo.jpg
    python cli.py profile --username johndoe --email jdoe@example.com --phone "+12025550143" --out report
"""

import typer
from rich.console import Console
from rich.table import Table

from core.aggregator import build_profile
from core.correlation import build_correlation_graph, graph_to_dict
from core.email_osint import check_email
from core.image_osint import analyze_image
from core.phone_osint import check_phone
from core.report import save_json, save_pdf
from core.store import (
    diff_latest_two,
    email_report_to_dict,
    list_scans,
    save_scan,
    username_report_to_dict,
)
from core.username import check_username

app = typer.Typer(help="Free, local OSINT digital footprint aggregator.")
console = Console()


@app.command()
def username(
    name: str,
    category: list[str] = typer.Option(None, help="Filter: dev, social, gaming, creative, misc"),
    permutations: bool = typer.Option(False, "--permutations", help="Also check common handle variants"),
):
    """Check a username across public platforms."""
    report = check_username(name, categories=category or None, check_permutations=permutations)

    table = Table(title=f"Username '{name}' — found on {len(report.found)} site(s)")
    table.add_column("Site")
    table.add_column("Confidence")
    if permutations:
        table.add_column("Matched as")
    table.add_column("URL")
    for r in sorted(report.found, key=lambda x: x.site):
        row = [r.site, r.confidence]
        if permutations:
            row.append(r.variant)
        row.append(r.url)
        table.add_row(*row)
    console.print(table)
    if permutations:
        console.print(f"[dim]Variants checked: {', '.join(report.variants_checked)}[/dim]")
    if report.inconclusive:
        console.print(f"[yellow]{len(report.inconclusive)} site(s) inconclusive (blocked/timed out).[/yellow]")

    save_scan("username", name, username_report_to_dict(report), hit_count=len(report.found))


@app.command()
def email(address: str):
    """Check an email's format, MX record, breach exposure, and provider registration."""
    report = check_email(address)
    console.print(f"Valid format: {report.valid_format}")
    console.print(f"Has MX record: {report.has_mx} ({', '.join(report.mx_hosts) or 'n/a'})")
    console.print(f"Breaches: {', '.join(report.breaches) or 'none'} — {report.breach_check_note}")

    table = Table(title="Provider registration checks")
    table.add_column("Provider")
    table.add_column("Result")
    table.add_column("Note")
    for p in report.providers:
        status = "registered" if p.exists else ("inconclusive" if p.exists is None else "not registered")
        table.add_row(p.provider, status, p.note)
    console.print(table)

    if report.enrichment:
        console.print(f"[dim]Hunter.io enrichment: {report.enrichment}[/dim]")
    elif report.enrichment_note:
        console.print(f"[dim]{report.enrichment_note}[/dim]")

    hit_count = sum(1 for p in report.providers if p.exists) + len(report.breaches)
    save_scan("email", address, email_report_to_dict(report), hit_count=hit_count)


@app.command()
def phone(number: str, region: str = typer.Option("US", help="Default region if number has no country code")):
    """Look up a phone number's validity, carrier, region, and line type."""
    report = check_phone(number, region)
    if report.error:
        console.print(f"[red]Error: {report.error}[/red]")
        raise typer.Exit(1)

    table = Table(title=f"Phone: {report.international}")
    table.add_column("Field")
    table.add_column("Value")
    for label, value in [
        ("Valid", report.valid),
        ("E.164", report.e164),
        ("Region", report.region),
        ("Carrier", report.carrier_name),
        ("Line type", report.line_type),
    ]:
        table.add_row(label, str(value))
    console.print(table)


@app.command()
def image(path: str):
    """Extract EXIF metadata (GPS, camera, timestamp) from a photo."""
    report = analyze_image(path)
    console.print(f"Camera: {report.camera_make} {report.camera_model}".strip())
    console.print(f"Captured: {report.datetime_original or 'unknown'}")
    if report.has_gps:
        console.print(f"[green]GPS found:[/green] {report.latitude}, {report.longitude}")
        console.print(f"Map: {report.maps_url}")
    else:
        console.print("[yellow]No GPS data in EXIF.[/yellow]")
    console.print("Reverse image search (manual upload required):")
    for name, url in report.reverse_search_links.items():
        if name != "note":
            console.print(f"  {name}: {url}")


@app.command()
def profile(
    username: str = typer.Option(None),
    email: str = typer.Option(None),
    phone: str = typer.Option(None),
    image: str = typer.Option(None, help="Path to a photo for EXIF extraction"),
    region: str = typer.Option("US"),
    out: str = typer.Option(None, help="Basename to write out.json / out.pdf"),
):
    """Run every module for a target and optionally export a combined report."""
    if not any([username, email, phone, image]):
        console.print("[red]Provide at least one of --username/--email/--phone/--image[/red]")
        raise typer.Exit(1)

    result = build_profile(username=username, email=email, phone=phone, image_path=image, default_region=region)
    console.print(result.summary)

    if out:
        save_json(result, f"{out}.json")
        save_pdf(result, f"{out}.pdf")
        console.print(f"[green]Saved {out}.json and {out}.pdf[/green]")


@app.command()
def graph(
    username: str = typer.Option(None),
    email: str = typer.Option(None),
    phone: str = typer.Option(None),
    region: str = typer.Option("US"),
    out: str = typer.Option(None, help="Path to write graph JSON (nodes/edges)"),
):
    """Build a correlation graph linking a target's identifiers to findings."""
    if not any([username, email, phone]):
        console.print("[red]Provide at least one of --username/--email/--phone[/red]")
        raise typer.Exit(1)

    result = build_profile(username=username, email=email, phone=phone, default_region=region)
    g = build_correlation_graph(result)

    table = Table(title=f"Correlation graph — {len(g.nodes)} nodes, {len(g.edges)} edges")
    table.add_column("From")
    table.add_column("Relation")
    table.add_column("To")
    label_by_id = {n.id: n.label for n in g.nodes}
    for e in g.edges:
        table.add_row(label_by_id.get(e.source, e.source), e.relation, label_by_id.get(e.target, e.target))
    console.print(table)

    if out:
        import json

        with open(out, "w") as f:
            json.dump(graph_to_dict(g), f, indent=2)
        console.print(f"[green]Saved {out}[/green]")


@app.command()
def history(limit: int = 20):
    """List locally cached scans (data/cache.db)."""
    scans = list_scans(limit=limit)
    table = Table(title=f"Scan history — last {len(scans)}")
    table.add_column("ID")
    table.add_column("Type")
    table.add_column("Target")
    table.add_column("Scanned at")
    table.add_column("Hits")
    for s in scans:
        table.add_row(str(s["id"]), s["target_type"], s["target"], s["scanned_at"], str(s["hit_count"]))
    console.print(table)


@app.command()
def diff(target_type: str, target: str):
    """Diff the two most recent scans of a target (username or email)."""
    result = diff_latest_two(target_type, target)
    if result is None:
        console.print("[yellow]Need at least two scans of this target to diff. Run the scan again later.[/yellow]")
        raise typer.Exit(1)

    console.print(f"Comparing {result['older_scanned_at']} → {result['newer_scanned_at']}")
    for item in result["added"]:
        console.print(f"[green]+ {item}[/green]")
    for item in result["removed"]:
        console.print(f"[red]- {item}[/red]")
    if not result["added"] and not result["removed"]:
        console.print("[dim]No change.[/dim]")


if __name__ == "__main__":
    app()
