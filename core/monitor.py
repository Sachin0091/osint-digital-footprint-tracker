"""Watchlist: re-check targets and record only exposures not seen before."""

import asyncio
import json
from contextlib import closing
from datetime import datetime, timezone

from core.leaks import check_leaks_async, parse_target
from core.store import _connect as _connect_store


def _connect():
    conn = _connect_store()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS watchlist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_type TEXT NOT NULL,
            target TEXT NOT NULL,
            added_at TEXT NOT NULL,
            last_checked TEXT,
            known_json TEXT NOT NULL DEFAULT '{}',  -- source name -> exposure keys
            failed_json TEXT NOT NULL DEFAULT '[]', -- sources that failed last time
            UNIQUE (target_type, target)
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            watch_id INTEGER NOT NULL,
            found_at TEXT NOT NULL,
            exposure_json TEXT NOT NULL
        );
        """
    )
    return conn


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def add_watch(target: str, target_type: str | None = None) -> dict:
    target_type, target = parse_target(target, target_type)
    with closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT OR IGNORE INTO watchlist (target_type, target, added_at) VALUES (?, ?, ?)",
            (target_type, target, _now()),
        )
    return {"target_type": target_type, "target": target}


def remove_watch(watch_id: int) -> bool:
    with closing(_connect()) as conn, conn:
        conn.execute("DELETE FROM alerts WHERE watch_id = ?", (watch_id,))
        return conn.execute("DELETE FROM watchlist WHERE id = ?", (watch_id,)).rowcount > 0


def list_watches() -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute("SELECT * FROM watchlist ORDER BY id").fetchall()
    return [
        {
            "id": r["id"],
            "target_type": r["target_type"],
            "target": r["target"],
            "last_checked": r["last_checked"],
            "known_count": len({k for keys in json.loads(r["known_json"]).values() for k in keys}),
            "failed_sources": json.loads(r["failed_json"]),
        }
        for r in rows
    ]


def list_alerts(limit: int = 100) -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT a.id, a.found_at, a.exposure_json, w.target_type, w.target FROM alerts a "
            "JOIN watchlist w ON w.id = a.watch_id ORDER BY a.id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "id": r["id"],
            "found_at": r["found_at"],
            "target_type": r["target_type"],
            "target": r["target"],
            "exposure": json.loads(r["exposure_json"]),
        }
        for r in rows
    ]


async def _check_one(watch) -> int:
    report = await check_leaks_async(watch["target"], watch["target_type"])
    known = json.loads(watch["known_json"])
    all_known = {k for keys in known.values() for k in keys}
    # A source's first successful answer is its baseline. Later answers are
    # compared with it, so an outage neither raises nor hides an alert.
    baselined = set(known)
    new = [e for e in report.exposures if e.source in baselined and e.key not in all_known]

    for status in report.sources:
        if status.ok:
            keys = {e.key for e in report.exposures if e.source == status.name}
            known[status.name] = sorted(keys | set(known.get(status.name, [])))

    now = _now()
    with closing(_connect()) as conn, conn:
        updated = conn.execute(
            "UPDATE watchlist SET last_checked = ?, known_json = ?, failed_json = ? WHERE id = ? AND known_json = ?",
            (now, json.dumps(known), json.dumps([s.name for s in report.sources if not s.ok]), watch["id"], watch["known_json"]),
        ).rowcount
        if not updated:  # removed, or another check finished first
            return 0
        conn.executemany(
            "INSERT INTO alerts (watch_id, found_at, exposure_json) VALUES (?, ?, ?)",
            [(watch["id"], now, json.dumps(e.__dict__)) for e in new],
        )
    return len(new)


async def check_watches_async() -> int:
    """Check every watched target. Returns how many new exposures were found."""
    with closing(_connect()) as conn:
        watches = [dict(r) for r in conn.execute("SELECT * FROM watchlist ORDER BY id")]
    # One target at a time: these are free services with rate limits.
    total = 0
    for watch in watches:
        total += await _check_one(watch)
    return total


def check_watches() -> int:
    return asyncio.run(check_watches_async())
