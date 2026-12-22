import httpx
import pytest
import respx

from core import username as u

SITE = {"name": "S", "url": "https://s.test/{}", "method": "status_code", "category": "dev", "confidence": "high"}


def use_sites(monkeypatch, *sites):
    monkeypatch.setattr(u, "load_sites", lambda: list(sites))


@respx.mock
@pytest.mark.parametrize("status,bucket", [(200, "found"), (404, "not_found"), (403, "inconclusive"), (429, "inconclusive"), (500, "inconclusive")])
def test_status_mapping(monkeypatch, status, bucket):
    use_sites(monkeypatch, SITE)
    respx.get("https://s.test/alice").respond(status)
    respx.get(url__regex=r"https://s\.test/q.*").respond(404)
    report = u.check_username("alice")
    assert [r.site for r in getattr(report, bucket)] == ["S"]


@respx.mock
def test_site_that_says_yes_to_everyone_is_inconclusive(monkeypatch):
    use_sites(monkeypatch, SITE)
    respx.get(url__regex=r"https://s\.test/.*").respond(200)
    report = u.check_username("alice")
    assert report.found == []
    assert "every username" in report.inconclusive[0].error


@respx.mock
def test_login_redirect_is_inconclusive(monkeypatch):
    use_sites(monkeypatch, SITE)
    respx.get("https://s.test/alice").mock(return_value=httpx.Response(302, headers={"location": "https://s.test/login"}))
    respx.get("https://s.test/login").respond(200)
    assert len(u.check_username("alice").inconclusive) == 1


@pytest.mark.parametrize("name", ["127.0.0.1/x#", "evil.com/", "a b", "", "a@b", "é"])
def test_unsafe_usernames_are_rejected(name):
    with pytest.raises(ValueError):
        u.check_username(name)
