import asyncio

import pytest
import respx

from core.aggregator import ProfileReport
from core.correlation import build_correlation_graph
from core.profiles import clean_url, identify, trace_links_async
from core.username import SiteResult, UsernameReport


@pytest.mark.parametrize("url,expected", [
    ("https://twitter.com/foo?s=1", ("X (Twitter)", "foo")),
    ("https://www.github.com/Foo/", ("GitHub", "Foo")),
    ("https://foo.tumblr.com/", ("Tumblr", "foo")),
    ("https://github.com/foo/repo", ("", "")),
    ("https://example.com", ("", "")),
])
def test_identify(url, expected):
    assert identify(url) == expected


@pytest.mark.parametrize("raw", ["javascript:alert(1)", "data:text/html,x", "", None, "ftp://a.com", "https://u@evil.com"])
def test_clean_url_rejects_non_web_links(raw):
    assert clean_url(raw) == ""


def mock_github(handle, **body):
    respx.get(f"https://api.github.com/users/{handle}").respond(json={"created_at": "2020-01-02T00:00:00Z", **body})
    respx.get(f"https://api.github.com/users/{handle}/social_accounts").respond(json=[])


@respx.mock
def test_links_are_followed_and_personal_values_are_not_kept():
    mock_github("alice", blog="alice.example", bio="also https://lichess.org/@/al1ce and https://github.com/friend",
                location="Springfield", email="alice@private.example")
    respx.get("https://lichess.org/api/user/al1ce").respond(json={"createdAt": 1600000000000, "profile": {"links": "https://github.com/alice"}})
    report = asyncio.run(trace_links_async([("GitHub", "alice")]))

    assert {(d.site, d.handle) for d in report.details} == {("GitHub", "alice"), ("Lichess", "al1ce")}
    assert "Springfield" not in repr(report) and "private.example" not in repr(report)
    assert report.details[0].exposes == ["email", "location"]
    assert "friend" not in repr([(link.to_site, link.to_handle) for link in report.links])

    found = SiteResult("GitHub", "https://github.com/alice", True, "dev", "high", "alice")
    other = SiteResult("VK", "https://vk.com/alice", True, "social", "high", "alice")
    graph = build_correlation_graph(ProfileReport("now", username=UsernameReport("alice", found=[found, other]), links=report))
    types = {n.label: n.type for n in graph.nodes}
    assert types["GitHub"] == "linked"  # promoted: its profile links out
    assert types["VK"] == "finding"  # name match only
    assert types["Lichess: al1ce"] == "linked"
    ids = {n.id for n in graph.nodes}
    assert len(ids) == len(graph.nodes)
    assert all(e.source in ids and e.target in ids for e in graph.edges)


@respx.mock
def test_unreadable_profile_becomes_a_note():
    respx.get("https://api.github.com/users/alice").respond(403)
    report = asyncio.run(trace_links_async([("GitHub", "alice")]))
    assert report.details == [] and "GitHub" in report.notes[0]
