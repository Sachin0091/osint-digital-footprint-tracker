"""Builds a node/edge graph linking a target's identifiers to what was found
about them, plus lightweight cross-module correlation (e.g. a username
matching the local part of an email address suggests the same handle is
reused, which is a genuine signal worth surfacing — not a new data source,
just a connection drawn between data the other modules already returned).
"""

from dataclasses import dataclass, field

from core.aggregator import ProfileReport


@dataclass
class Node:
    id: str
    label: str
    type: str  # target | identifier | finding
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

        for b in profile.email.breaches:
            bid = _slug("breach", b)
            g.nodes.append(Node(id=bid, label=b, type="finding", confidence="high"))
            g.edges.append(Edge(eid, bid, "exposed in breach"))

    if profile.phone and profile.phone.valid:
        phid = _slug("phone", profile.phone.e164)
        g.nodes.append(Node(id=phid, label=profile.phone.international, type="identifier"))
        g.edges.append(Edge(target_id, phid, "uses phone"))
        if profile.phone.region:
            rid = _slug("region", profile.phone.region)
            g.nodes.append(Node(id=rid, label=profile.phone.region, type="finding", confidence="high"))
            g.edges.append(Edge(phid, rid, "located in"))

    if profile.image and profile.image.has_gps:
        imid = _slug("image", profile.image.filename)
        g.nodes.append(Node(id=imid, label=profile.image.filename, type="identifier"))
        g.edges.append(Edge(target_id, imid, "provided photo"))
        gid = _slug("gps", str(profile.image.latitude), str(profile.image.longitude))
        g.nodes.append(
            Node(id=gid, label=f"{profile.image.latitude:.3f}, {profile.image.longitude:.3f}", type="finding", confidence="high", url=profile.image.maps_url)
        )
        g.edges.append(Edge(imid, gid, "GPS location"))

    # Cross-correlation: same handle reused as both a username and an email
    # local-part is a strong "same person" signal worth drawing out explicitly.
    if email_local_parts & username_variants and profile.username and profile.email:
        uid = _slug("username", profile.username.username)
        eid = _slug("email", profile.email.email)
        g.edges.append(Edge(uid, eid, "matching handle"))

    return g


def graph_to_dict(g: Graph) -> dict:
    return {
        "nodes": [n.__dict__ for n in g.nodes],
        "edges": [e.__dict__ for e in g.edges],
    }
