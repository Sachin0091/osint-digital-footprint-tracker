"""Local SQLite-backed scan history: every username/email lookup is logged
with a timestamp so a target can be re-scanned later and diffed against its
previous result ("this account appeared since last time"). Also doubles as
a short-TTL cache to avoid hammering the same platforms on repeat runs.
"""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "cache.db"

DEFAULT_CACHE_TTL_SECONDS = 3600


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_type TEXT NOT NULL,
            target TEXT NOT NULL,
            scanned_at TEXT NOT NULL,
            hit_count INTEGER NOT NULL,
            data_json TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target_type, target)")
    return conn


def save_scan(target_type: str, target: str, data: dict, hit_count: int) -> int:
    with closing(_connect()) as conn:
        cur = conn.execute(
            "INSERT INTO scans (target_type, target, scanned_at, hit_count, data_json) VALUES (?, ?, ?, ?, ?)",
            (target_type, target, datetime.now(timezone.utc).isoformat(), hit_count, json.dumps(data)),
        )
        conn.commit()
        return cur.lastrowid


def get_latest(target_type: str, target: str, max_age_seconds: int | None = None) -> dict | None:
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT * FROM scans WHERE target_type = ? AND target = ? ORDER BY scanned_at DESC LIMIT 1",
            (target_type, target),
        ).fetchone()
    if not row:
        return None
    if max_age_seconds is not None:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(row["scanned_at"])).total_seconds()
        if age > max_age_seconds:
            return None
    return {
        "id": row["id"],
        "target_type": row["target_type"],
        "target": row["target"],
        "scanned_at": row["scanned_at"],
        "hit_count": row["hit_count"],
        "data": json.loads(row["data_json"]),
    }


def list_scans(limit: int = 50) -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT id, target_type, target, scanned_at, hit_count FROM scans ORDER BY scanned_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_scan_by_id(scan_id: int) -> dict | None:
    with closing(_connect()) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        return None
    return {
        "id": row["id"],
        "target_type": row["target_type"],
        "target": row["target"],
        "scanned_at": row["scanned_at"],
        "hit_count": row["hit_count"],
        "data": json.loads(row["data_json"]),
    }


def username_report_to_dict(report) -> dict:
    return {
        "username": report.username,
        "found": [r.__dict__ for r in report.found],
        "not_found_count": len(report.not_found),
        "inconclusive_count": len(report.inconclusive),
        "variants_checked": report.variants_checked,
    }


def email_report_to_dict(report) -> dict:
    return {
        "email": report.email,
        "valid_format": report.valid_format,
        "has_mx": report.has_mx,
        "mx_hosts": report.mx_hosts,
        "breaches": report.breaches,
        "breach_details": report.breach_details,
        "breach_check_note": report.breach_check_note,
        "providers": [p.__dict__ for p in report.providers],
    }


def _extract_hits(target_type: str, data: dict) -> set[str]:
    if target_type == "username":
        return {f["site"] for f in data.get("found", [])}
    if target_type == "email":
        hits = {f"provider:{p['provider']}" for p in data.get("providers", []) if p.get("exists")}
        hits |= {f"breach:{b}" for b in data.get("breaches", [])}
        return hits
    return set()


def diff_latest_two(target_type: str, target: str) -> dict | None:
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT * FROM scans WHERE target_type = ? AND target = ? ORDER BY scanned_at DESC LIMIT 2",
            (target_type, target),
        ).fetchall()
    if len(rows) < 2:
        return None

    newer, older = rows[0], rows[1]
    newer_hits = _extract_hits(target_type, json.loads(newer["data_json"]))
    older_hits = _extract_hits(target_type, json.loads(older["data_json"]))

    return {
        "target_type": target_type,
        "target": target,
        "older_scanned_at": older["scanned_at"],
        "newer_scanned_at": newer["scanned_at"],
        "added": sorted(newer_hits - older_hits),
        "removed": sorted(older_hits - newer_hits),
        "unchanged": sorted(newer_hits & older_hits),
    }
