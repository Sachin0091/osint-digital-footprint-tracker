"""Builds a node/edge graph linking a target's identifiers to what was found
about them, plus lightweight cross-module correlation (e.g. a username
matching the local part of an email address suggests the same handle is
reused, which is a genuine signal worth surfacing — not a new data source,
just a connection drawn between data the other modules already returned).
"""

from dataclasses import dataclass, field
from urllib.parse import urlsplit

from core.aggregator import ProfileReport


MAX_BREACH_NODES = 12  # keeps the map readable; the report lists all of them


@dataclass
class Node:
    id: str
    label: str
    type: str  # target | identifier | finding | linked | breach
    confidence: str = ""
    url: str = ""


@dataclass
class Edge:
    source: str
    target: str
    relation: str


@dataclass
class Graph:
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)


def _slug(*parts: str) -> str:
    return "::".join(p.lower() for p in parts if p)


def build_correlation_graph(profile: ProfileReport) -> Graph:
    g = Graph()
    target_id = "target"
    g.nodes.append(Node(id=target_id, label="Target", type="target"))

    email_local_parts: set[str] = set()
    username_variants: set[str] = set()

    if profile.username:
        uid = _slug("username", profile.username.username)
        g.nodes.append(Node(id=uid, label=f"@{profile.username.username}", type="identifier"))
        g.edges.append(Edge(target_id, uid, "uses handle"))

        for r in profile.username.found:
            fid = _slug("site", r.site, r.variant)
            g.nodes.append(Node(id=fid, label=r.site, type="finding", confidence=r.confidence, url=r.url))
            g.edges.append(Edge(uid, fid, f"registered as {r.variant}" if r.variant != profile.username.username else "registered"))
            username_variants.add(r.variant.lower())

    if profile.email:
        eid = _slug("email", profile.email.email)
        g.nodes.append(Node(id=eid, label=profile.email.email, type="identifier"))
        g.edges.append(Edge(target_id, eid, "uses email"))

        local_part = profile.email.email.split("@", 1)[0].lower()
        email_local_parts.add(local_part)

        for p in profile.email.providers:
            if p.exists:
                pid = _slug("provider", p.provider)
                g.nodes.append(Node(id=pid, label=p.provider, type="finding", confidence="high"))
                g.edges.append(Edge(eid, pid, "registered"))

        for b in profile.email.breaches[:MAX_BREACH_NODES]:
            bid = _slug("breach", b)
            g.nodes.append(Node(id=bid, label=b, type="breach", confidence="high"))
            g.edges.append(Edge(eid, bid, "exposed in breach"))

        hidden = len(profile.email.breaches) - MAX_BREACH_NODES
        if hidden > 0:
            mid = _slug("breach", "more")
            g.nodes.append(Node(id=mid, label=f"+{hidden} more breaches", type="breach", confidence="high"))
            g.edges.append(Edge(eid, mid, "exposed in breach"))

    if profile.phone and profile.phone.valid:
        phid = _slug("phone", profile.phone.e164)
        g.nodes.append(Node(id=phid, label=profile.phone.international, type="identifier"))
        g.edges.append(Edge(target_id, phid, "uses phone"))
        if profile.phone.region:
            rid = _slug("region", profile.phone.region)
            g.nodes.append(Node(id=rid, label=profile.phone.region, type="finding", confidence="high"))
            g.edges.append(Edge(phid, rid, "number registered in"))

    if profile.image and profile.image.has_gps:
        imid = _slug("image", profile.image.filename)
        g.nodes.append(Node(id=imid, label=profile.image.filename, type="identifier"))
        g.edges.append(Edge(target_id, imid, "provided photo"))
        gid = _slug("gps", str(profile.image.latitude), str(profile.image.longitude))
        g.nodes.append(
            Node(id=gid, label=f"{profile.image.latitude:.3f}, {profile.image.longitude:.3f}", type="finding", confidence="high", url=profile.image.maps_url)
        )
        g.edges.append(Edge(imid, gid, "GPS location"))

    for report in profile.leaks:
        if report.exposures:
            lid = _slug("infostealer", report.target_type)
            relation = "handle appears in" if report.target_type == "username" else "appears in"
            g.nodes.append(Node(id=lid, label=f"Malware logs ({len(report.exposures)})", type="breach"))
            g.edges.append(Edge(_slug(report.target_type, report.target), lid, relation))

    if profile.links:
        _add_links(g, profile)

    # Cross-correlation: same handle reused as both a username and an email
    # local-part is a hint, not proof, that both belong to the same person.
    if email_local_parts & username_variants and profile.username and profile.email:
        uid = _slug("username", profile.username.username)
        eid = _slug("email", profile.email.email)
        g.edges.append(Edge(uid, eid, "matching handle"))

    return g


def _add_links(g: Graph, profile: ProfileReport) -> None:
    """Draw links that profile owners published themselves.

    An account someone's own profile points at (or that points at another one)
    is promoted from "finding" (same name only) to "linked".
    """
    nodes = {n.id: n for n in g.nodes}

    def node_for(site: str, handle: str, url: str) -> Node:
        nid = _slug("email", handle) if site == "Gravatar" and "@" in handle else _slug("site", site, handle)
        if not site:
            nid = _slug("web", url.rstrip("/"))
        if nid not in nodes:
            label = f"{site}: {handle}" if site else (urlsplit(url).hostname + urlsplit(url).path).rstrip("/")
            nodes[nid] = Node(id=nid, label=label, type="linked", confidence="high", url=url)
            g.nodes.append(nodes[nid])
        return nodes[nid]

    detail_urls = {(d.site, d.handle.lower()): d.url for d in profile.links.details}
    for link in profile.links.links:
        source = node_for(link.from_site, link.from_handle, detail_urls[(link.from_site, link.from_handle.lower())])
        target = node_for(link.to_site, link.to_handle, link.url)
        for n in (source, target):
            if n.type == "finding":
                n.type = "linked"
        g.edges.append(Edge(source.id, target.id, "verified link" if link.verified else "links to"))


def graph_to_dict(g: Graph) -> dict:
    return {
        "nodes": [n.__dict__ for n in g.nodes],
        "edges": [e.__dict__ for e in g.edges],
    }
