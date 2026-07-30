# OSINT Digital Footprint Tracker

A free, local, open-source OSINT aggregator built for a bachelor's degree
cybersecurity project. Given a username, email, phone number, or photo, it
pulls together everything that's genuinely available **for free** from
public sources: registered-username enumeration, email registration/breach
signals, phone carrier/region lookup, and EXIF metadata (including GPS)
from images.

It runs entirely on your machine. No paid APIs are required for the core
functionality; two optional integrations (HaveIBeenPwned breach search,
Hunter.io email verification) accept your own API key if you want them —
everything else is 100% free.

Beyond the four core modules, it also builds a **correlation graph** linking
a target's identifiers to everything found about them (drag/zoom/click nodes
to open the source), and keeps a local **scan history** (SQLite) so you can
re-scan a target later and see what changed.

**What this project deliberately does *not* do:** it will not scrape LinkedIn,
Google, or other platforms to build a rich personal dossier (name, job title,
employer, connections) the way commercial "email lookup" services do —
those services are built on paid data-broker feeds (Apollo.io, PeopleDataLabs)
and/or ToS-violating scraping. Neither is free, legal to redistribute, or
something this project will automate. See `core/email_osint._check_enrichment`
for the pattern to follow if you want to plug in your *own* paid, ToS-compliant
provider.

## ⚠️ Legal & ethical use

This is a dual-use OSINT tool, same category as [Sherlock](https://github.com/sherlock-project/sherlock),
[theHarvester](https://github.com/laramies/theHarvester), and [holehe](https://github.com/megadose/holehe).
Only use it against:
- **Yourself**, to audit your own digital footprint
- Subjects who have given **explicit informed consent**
- Targets within an **authorized security research / CTF / pentest scope**

Do not use this to stalk, harass, or investigate someone without their
knowledge or consent. Some jurisdictions criminalize unauthorized tracking
of a person's location or online activity regardless of intent. Several
target platforms' Terms of Service prohibit automated querying of their
service — you are responsible for complying with the ToS of any site this
tool checks against. This project is provided for education and defensive
security research; the author takes no responsibility for misuse.

## What it does (and what it honestly can't)

| Module | What's checked | Free? | Reliability |
|---|---|---|---|
| Username | Existence across 75 platforms (dev/social/gaming/creative/misc), plus optional common-handle permutation checking | Yes | Varies per site — each entry is tagged `high`/`medium`/`low` confidence based on how reliably that platform's 404 behavior can be detected without a browser or paid API |
| Email | Format validity, MX record, registration on 5 providers (Firefox Accounts, Microsoft/O365, Spotify, Duolingo — GitHub's check is disabled, see below) via public signup/reset-flow signals | Yes | Provider checks are best-effort and can break if a platform changes its signup flow. GitHub's endpoint is now behind DataDome anti-bot protection; rather than bypass it (bot-detection evasion), the check reports "inconclusive" honestly |
| Email breaches | HaveIBeenPwned breach-account lookup | **No** — requires a paid API key (a few $/month) since HIBP restricted this endpoint in 2024 | High, when a key is supplied |
| Phone | Validity, formatting, region, carrier, line type (via Google's libphonenumber) | Yes | High — this is the same data your phone's dialer uses |
| Image | EXIF GPS coordinates, camera make/model, capture timestamp | Yes | High, but only works if the image still has its original EXIF data (most social platforms strip it on upload) |
| Reverse image search | Generates links to Google Lens / Yandex / TinEye / Bing | Yes, but manual | There is no free API for this — you have to upload the photo yourself at each link |
| Email enrichment | Deliverability/quality score via Hunter.io's Email Verifier | Optional — free tier (25/month, no card) or your own paid key | Not identity data (no name/company) — that tier of Hunter's product is paid and this project doesn't call it |
| Correlation graph | Nodes/edges linking target → identifiers → findings, with cross-checks (e.g. same handle used as both username and email local-part) | Yes | Only draws connections between data the other modules already returned — not a new data source |
| Scan history & diff | Every username/email scan is logged locally (SQLite) with a timestamp; re-scanning shows what was added/removed since last time | Yes | Local only, never leaves your machine |

There is **no free way** to reverse-lookup a phone number to an owner's
name, or to do an automated reverse image search — any tool claiming
otherwise for free is either non-functional or reselling scraped/leaked
data. This project doesn't pretend otherwise.

## Requirements
- macOS/Linux/Windows, Python 3.11+
- No GPU or heavy hardware needed (I/O-bound, not compute-bound) — runs fine on an 8GB M2 MacBook

## Setup
```bash
cd osint-digital-footprint-tracker
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # optional: add HIBP_API_KEY if you have one
```

## Usage

### CLI
```bash
python cli.py username johndoe
python cli.py email jdoe@example.com
python cli.py phone "+1 202 555 0143"
python cli.py image photo.jpg
python cli.py profile --username johndoe --email jdoe@example.com --out report
```

### Web UI
```bash
uvicorn api.main:app --reload --port 8000
```
Then open http://localhost:8000

## Architecture
```
core/            module logic (shared by both CLI and web API)
  username.py      site-enumeration engine + data/sites.json
  email_osint.py   format/MX validation, breach lookup, provider checks
  phone_osint.py   libphonenumber wrapper
  image_osint.py   EXIF extraction + reverse-search link generator
  aggregator.py    runs modules concurrently, builds one combined profile
  report.py        JSON/PDF export
cli.py           Typer CLI
api/main.py      FastAPI backend (thin wrapper over core/)
web/             static HTML/CSS/JS dashboard served by FastAPI
data/sites.json  username-checking site definitions (extend this to add more sites)
```

## Extending
- Add a site to `data/sites.json` to extend username enumeration — no code changes needed.
- Add a provider function to `core/email_osint.py`'s `_check_providers` list to add another email-registration signal.
- Contributions welcome once this is public on GitHub.

## License
MIT — see [LICENSE](LICENSE).
