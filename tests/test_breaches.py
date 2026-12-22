import asyncio
import hashlib

import respx

from core import email_osint
from core.advice import build_actions
from core.aggregator import ProfileReport
from core.email_osint import EmailReport
from core.password import count_exposures

XON = "https://api.xposedornot.com/v1/breach-analytics"


@respx.mock
def test_breach_details(monkeypatch):
    monkeypatch.setattr(email_osint, "HIBP_API_KEY", "")
    respx.get(XON).respond(json={"ExposedBreaches": {"breaches_details": [
        {"breach": "Acme", "xposed_date": "2021", "xposed_data": "Email addresses;Passwords"}]}})
    details, note = asyncio.run(email_osint._check_breaches("a@b.co"))
    assert details == [{"name": "Acme", "year": "2021", "data": ["Email addresses", "Passwords"]}]
    assert note == ""

    email = EmailReport("a@b.co", True, breaches=["Acme"], breach_details=details)
    assert build_actions(ProfileReport("now", email=email))[0].severity == "high"


@respx.mock
def test_clean_email_and_failed_lookup_read_differently(monkeypatch):
    monkeypatch.setattr(email_osint, "HIBP_API_KEY", "")
    respx.get(XON).respond(json={"ExposedBreaches": None})
    assert asyncio.run(email_osint._check_breaches("a@b.co")) == ([], "No breaches found.")
    respx.get(XON).respond(500)
    assert "500" in asyncio.run(email_osint._check_breaches("a@b.co"))[1]


@respx.mock
def test_password_sends_only_hash_prefix():
    digest = hashlib.sha1(b"hunter2").hexdigest().upper()
    route = respx.get(f"https://api.pwnedpasswords.com/range/{digest[:5]}").respond(text=f"{'0' * 35}:3\r\n{digest[5:]}:42\r\n")
    assert count_exposures("hunter2") == 42
    assert digest[5:] not in str(route.calls[0].request.url)
