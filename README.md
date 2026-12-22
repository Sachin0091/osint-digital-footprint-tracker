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
something this project will automate. When a public profile shows a
location, employer, email or real name, the tool records only that this *kind*
of data is exposed, not the value. It also never retrieves or displays leaked
passwords or breach records. Dark web coverage comes from public services that
track leaks; the tool does not connect to Tor, forums or leak sites, and it drops
the masked passwords, IP addresses and computer names some of them return. See `core/email_osint._check_enrichment`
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
| Username | Existence across 79 platforms (dev/social/gaming/creative/misc), plus optional common-handle permutation checking | Yes | Varies per site — each entry is tagged `high`/`medium`/`low` confidence based on how reliably that platform's 404 behavior can be detected without a browser or paid API. Every hit is re-tested with a random handle; sites that say yes to everything are reported as inconclusive |
| Email | Format validity, MX record, registration on 5 providers (Firefox Accounts, Microsoft/O365, Spotify, Duolingo — GitHub's check is disabled, see below) via public signup/reset-flow signals | Yes | Provider checks are best-effort and can break if a platform changes its signup flow. GitHub's endpoint is now behind DataDome anti-bot protection; rather than bypass it (bot-detection evasion), the check reports "inconclusive" honestly |
| Linked accounts | Links that people publish on their own GitHub, Codeberg, Bluesky, Mastodon, Keybase, Hacker News, DEV, Docker Hub, Lichess and Gravatar profiles, followed up to two hops | Yes | High for "verified" links (Keybase proofs, Mastodon rel=me, Gravatar); medium for self-declared ones, which can point at someone else |
| Email breaches | Breach names, years and *types* of data exposed, from [XposedOrNot](https://xposedornot.com). HaveIBeenPwned results are merged in if you add a key | Yes (HIBP key is paid and optional) | High |
| Dark web and leaks | An email, username or domain in breaches (XposedOrNot, HIBP), logs from password-stealing malware ([Hudson Rock](https://www.hudsonrock.com/free-tools)) and, for domains, ransomware leak sites ([RansomLook](https://www.ransomlook.io)) | Yes | Good for email and domain matches. Username and organization-name matches are marked "name match only". Private forums and closed Telegram channels are not covered |
| Watchlist | Re-checks targets and lists only exposures that are new since the first check | Yes | As good as the sources above; a source that fails is shown as not checked |
| Password check | How often a password appears in breaches, via HIBP's Pwned Passwords. Only the first 5 characters of its hash are sent | Yes | High |
| What to fix first | A prioritized list built from the findings | Yes | As good as the findings behind it |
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

### What leaves your machine
Usernames go to the sites being checked and to Hudson Rock. Domains go to HIBP,
Hudson Rock and RansomLook. Email addresses go to XposedOrNot, Hudson Rock and
the registration-check providers (plus HIBP/Hunter if you set a key), and a
SHA-256 hash of the address goes to Gravatar. Scan history stays in
`data/cache.db`, which git ignores.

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
python cli.py leaks example.com     # or an email or username
python cli.py watch jdoe@example.com
python cli.py monitor --every 24    # hours; leave out --every to check once
python cli.py password            # prompts, input hidden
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
  profiles.py      reads public profiles, follows the links they publish
  leaks.py         breaches, malware logs, ransomware leak sites
  monitor.py       watchlist and new-exposure alerts
  password.py      breached-password check (k-anonymity)
  advice.py        turns findings into a fix list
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

## Tests
```bash
pip install -r requirements-dev.txt
pytest
```

## Roadmap
- Import the [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) site list for much wider username coverage (data is CC BY-SA 4.0, credit required)
- Domain module: RDAP registration, DNS/SPF/DMARC, subdomains from certificate transparency logs
- Git commit check: list which of your own public repos expose your email address in commits
- Desktop or email notification when the watchlist finds something new
- Document metadata (PDF/Office author, software, edit history), next to photo EXIF
- Avatar matching by perceptual hash between accounts already linked to each other
- Account-deletion links per site, so the fix list goes straight to the right page

## License
MIT — see [LICENSE](LICENSE).
