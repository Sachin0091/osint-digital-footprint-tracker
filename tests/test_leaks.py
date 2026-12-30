import asyncio
import json

import pytest
import respx
from fastapi.testclient import TestClient

from api.main import app
from core import leaks, monitor, store
from core.advice import build_actions
from core.aggregator import ProfileReport
from core.leaks import HUDSON_ROCK, check_leaks_async, leak_report_to_dict, parse_target

RANSOM = "https://www.ransomlook.io/api/search"
HIBP = "https://haveibeenpwned.com/api/v3/breaches"
STEALER = {"stealers": [{
    "date_compromised": "2026-01-02T00:00:00Z", "stealer_family": "Lumma", "total_user_services": 3,
    "total_corporate_services": 1, "ip": "10.9.**.**", "computer_name": "HOME-PC", "malware_path": "C:\\x.exe",
    "top_passwords": ["s****t"], "top_logins": ["j***@b.co"]}]}


@pytest.fixture(autouse=True)
def local(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(leaks, "HIBP_API_KEY", "")


def run(*args):
    return asyncio.run(check_leaks_async(*args))


@pytest.mark.parametrize("text, given, expected", [
    ("Me@Example.org", None, ("email", "me@example.org")),
    ("@jane", None, ("username", "jane")),
    ("WWW.Acme.com", None, ("domain", "acme.com")),
    ("john.doe", "username", ("username", "john.doe")),
])
def test_parse_target(text, given, expected):
    assert parse_target(text, given) == expected


@pytest.mark.parametrize("text, given", [("a@b", None), ("evil.com/#", None), ("acme", "domain"), ("x", "phone"), ("", None)])
def test_bad_targets(text, given):
    with pytest.raises(ValueError):
        parse_target(text, given)


@respx.mock
def test_infostealer_drops_machine_and_credential_data():
    respx.get(f"{HUDSON_ROCK}/search-by-username").respond(json=STEALER)
    report = run("jane")
    assert report.exposures[0].date == "2026-01-02" and "4 service" in report.exposures[0].detail
    assert report.exposures[0].name_only
    text = json.dumps(leak_report_to_dict(report))
    assert not any(s in text for s in ("10.9", "HOME-PC", "x.exe", "s****t", "j***"))
    assert build_actions(ProfileReport("now", leaks=[report]))[0].severity == "medium"


@respx.mock
def test_ransomware_keeps_only_real_matches():
    respx.get(HIBP).respond(json=[])
    respx.get(f"{HUDSON_ROCK}/search-by-domain").respond(json={"employees": 0, "users": 0})
    post = lambda title, text: {"post_title": title, "description": text, "group_name": "g", "discovered": "2026-01-01 10:00"}
    respx.get(RANSOM).respond(json={"posts": [
        post("Victim A", "see acme.com."), post("Acme Ltd", ""), post("Dealer", "sells acme parts"),
        post("Victim B", "notacme.com"), post("Victim C", "acme.com.br")]})
    found = {e.title: e.name_only for e in run("acme.com").exposures}
    assert found == {"Victim A": False, "Acme Ltd": True}


@respx.mock
def test_failed_source_is_reported_not_hidden():
    respx.get(f"{HUDSON_ROCK}/search-by-username").respond(429)
    assert run("jane").sources[0].note == "Returned status 429"
    respx.get(f"{HUDSON_ROCK}/search-by-username").respond(json={"changed": 1})
    assert not run("jane").sources[0].ok


@respx.mock
def test_monitor_alerts_only_on_new_exposures():
    route = respx.get(f"{HUDSON_ROCK}/search-by-username")
    monitor.add_watch("jane")
    monitor.add_watch("jane")
    assert len(monitor.list_watches()) == 1

    route.respond(500)
    assert monitor.check_watches() == 0
    assert monitor.list_watches()[0]["failed_sources"] == ["Hudson Rock"]
    route.respond(json=STEALER)  # first successful answer is the baseline
    assert monitor.check_watches() == 0
    route.respond(500)
    assert monitor.check_watches() == 0
    newer = STEALER["stealers"][0] | {"date_compromised": "2026-05-05T00:00:00Z"}
    route.respond(json={"stealers": STEALER["stealers"] + [newer]})
    assert monitor.check_watches() == 1
    assert monitor.check_watches() == 0
    assert [a["exposure"]["date"] for a in monitor.list_alerts()] == ["2026-05-05"]

    monitor.remove_watch(monitor.list_watches()[0]["id"])
    assert monitor.list_watches() == monitor.list_alerts() == []


def test_watch_api_needs_confirmation_and_blocks_other_sites():
    client = TestClient(app, base_url="http://localhost:8000")
    assert client.post("/api/watch", json={"target": "jane"}).status_code == 400
    body = {"target": "jane", "authorized": True}
    assert client.post("/api/watch", json=body, headers={"sec-fetch-site": "cross-site"}).status_code == 403
    assert client.get("/api/watch").json()["watches"] == []
    assert client.post("/api/watch", json=body).status_code == 200
    watch_id = client.get("/api/watch").json()["watches"][0]["id"]
    assert client.delete(f"/api/watch/{watch_id}").status_code == 200
    assert client.delete(f"/api/watch/{watch_id}").status_code == 404
