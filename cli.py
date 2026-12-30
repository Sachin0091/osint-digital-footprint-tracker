"""OSINT Digital Footprint Tracker — CLI.

Usage examples:
    python cli.py username johndoe
    python cli.py email jdoe@example.com
    python cli.py phone "+1 202-555-0143"
    python cli.py image photo.jpg
    python cli.py profile --username johndoe --email jdoe@example.com --phone "+12025550143" --out report
"""

import time

import httpx
import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from core.aggregator import build_profile
from core.correlation import build_correlation_graph, graph_to_dict
from core.email_osint import check_email
from core.image_osint import analyze_image
from core.leaks import check_leaks
from core.monitor import add_watch, check_watches, list_alerts, list_watches, remove_watch
from core.password import count_exposures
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


def _build(**kwargs):
    try:
        return build_profile(**kwargs)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)


@app.command()
def username(
    name: str,
    category: list[str] = typer.Option(None, help="Filter: dev, social, gaming, creative, misc"),
    permutations: bool = typer.Option(False, "--permutations", help="Also check common handle variants"),
):
    """Check a username across public platforms."""
    try:
        report = check_username(name, categories=category or None, check_permutations=permutations)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)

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
    if report.breach_details:
        breaches = Table(title=f"Known breaches ({len(report.breach_details)})")
        for column in ("Breach", "Year", "Data types exposed"):
            breaches.add_column(column)
        for b in report.breach_details:
            breaches.add_row(b["name"], b["year"], ", ".join(b["data"]) or "not listed")
        console.print(breaches)
    if report.breach_check_note:
        console.print(f"Breaches: {report.breach_check_note}")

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


def _exposure_table(title: str, exposures: list[dict]) -> Table:
    table = Table(title=title)
    for column in ("Date", "Kind", "Finding", "Detail", "Source"):
        table.add_column(column)
    for e in exposures:
        name = e["title"] + (" (name match only)" if e["name_only"] else "")
        table.add_row(e["date"] or "unknown", e["kind"], escape(name), escape(e["detail"]), e["source"])
    return table


@app.command()
def leaks(target: str, type: str = typer.Option(None, help="email, username or domain (guessed if not given)")):
    """Look for an email, username or domain in breaches, malware logs and ransomware leak sites."""
    try:
        report = check_leaks(target, type)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)
    if report.exposures:
        title = f"{report.target}: {len(report.exposures)} exposure(s)"
        console.print(_exposure_table(title, [e.__dict__ for e in report.exposures]))
    elif all(s.ok for s in report.sources):
        console.print("[green]Nothing found.[/green]")
    for s in report.sources:
        if not s.ok:
            console.print(f"[yellow]{s.name} not checked: {escape(s.note)}[/yellow]")


@app.command()
def watch(target: str, type: str = typer.Option(None, help="email, username or domain (guessed if not given)")):
    """Add a target to the watchlist."""
    typer.confirm("Is this yours, or do you have permission to monitor it?", abort=True)
    try:
        added = add_watch(target, type)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1)
    console.print(f"Watching {added['target_type']} {added['target']}. Run 'monitor' to check it.")


@app.command()
def unwatch(watch_id: int):
    """Remove a target from the watchlist, with its alerts."""
    if not remove_watch(watch_id):
        console.print("[red]No such watchlist ID.[/red]")
        raise typer.Exit(1)
    console.print("Removed.")


@app.command()
def monitor(every: float = typer.Option(None, min=1, help="Keep running and check again every N hours")):
    """Check the watchlist and show only exposures that are new since the last check."""
    while True:
        new = check_watches()
        table = Table(title="Watchlist")
        for column in ("ID", "Type", "Target", "Known exposures", "Not checked"):
            table.add_column(column)
        for w in list_watches():
            table.add_row(str(w["id"]), w["target_type"], w["target"], str(w["known_count"]), ", ".join(w["failed_sources"]))
        console.print(table)
        if new:
            alerts = list_alerts(limit=new)
            rows = [a["exposure"] | {"title": f"{a['target']}: {a['exposure']['title']}"} for a in alerts]
            console.print(_exposure_table(f"{new} new exposure(s)", rows))
        else:
            console.print("[dim]No new exposures. The first check of a target only records what is already known.[/dim]")
        if every is None:
            return
        time.sleep(every * 3600)


@app.command()
def password():
    """Check if a password appears in known breaches (typed hidden, never sent)."""
    value = typer.prompt("Password", hide_input=True)
    try:
        count = count_exposures(value)
    except httpx.HTTPError as exc:
        console.print(f"[red]Lookup failed: {type(exc).__name__}[/red]")
        raise typer.Exit(1)
    if count:
        console.print(f"[red]Seen {count:,} times in breaches. Stop using it everywhere.[/red]")
    else:
        console.print("[green]Not found in known breaches.[/green]")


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

    result = _build(username=username, email=email, phone=phone, image_path=image, default_region=region)
    console.print(result.summary)
    if result.links and result.links.links:
        table = Table(title="Links published on profiles")
        for column in ("From", "To", "Verified"):
            table.add_column(column)
        for link in result.links.links:
            table.add_row(f"{link.from_site}: {link.from_handle}", link.url, "yes" if link.verified else "")
        console.print(table)
    for a in result.actions:
        console.print(f"[bold]{a.severity.upper()}[/bold] {a.title}. [dim]{a.detail}[/dim]")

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

    result = _build(username=username, email=email, phone=phone, default_region=region)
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
