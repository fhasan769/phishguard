"""SQLite persistence for scan history."""
from __future__ import annotations

import json
import os
import sqlite3
import threading

from .models import ScanResult

DB_PATH = os.getenv("PHISHGUARD_DB", "phishguard.db")
_lock = threading.Lock()


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


def init() -> None:
    with _lock, _conn() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scanned_at TEXT, channel TEXT, sender TEXT, subject TEXT,
            verdict TEXT, score INTEGER, data TEXT, source_id TEXT UNIQUE)""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_scans_time ON scans(scanned_at)")


def seen(source_id: str) -> bool:
    with _lock, _conn() as c:
        return c.execute("SELECT 1 FROM scans WHERE source_id=?", (source_id,)).fetchone() is not None


def save(r: ScanResult, source_id: str | None = None) -> ScanResult:
    with _lock, _conn() as c:
        cur = c.execute(
            "INSERT OR IGNORE INTO scans(scanned_at, channel, sender, subject, verdict, score, data, source_id)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (r.scanned_at, r.channel, r.sender, r.subject, r.verdict, r.score, json.dumps(r.to_dict()), source_id))
        r.id = cur.lastrowid
    return r


def recent(limit: int = 100, verdict: str | None = None, channel: str | None = None) -> list[dict]:
    q, args = "SELECT id, data FROM scans WHERE 1=1", []
    if verdict:
        q += " AND verdict=?"
        args.append(verdict)
    if channel:
        q += " AND channel=?"
        args.append(channel)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    with _lock, _conn() as c:
        rows = c.execute(q, args).fetchall()
    out = []
    for row in rows:
        d = json.loads(row["data"])
        d["id"] = row["id"]
        out.append(d)
    return out


def stats() -> dict:
    with _lock, _conn() as c:
        rows = c.execute("SELECT channel, verdict, COUNT(*) n FROM scans GROUP BY channel, verdict").fetchall()
    s = {"total": 0, "safe": 0, "suspicious": 0, "dangerous": 0, "by_channel": {}}
    for r in rows:
        s["total"] += r["n"]
        s[r["verdict"]] = s.get(r["verdict"], 0) + r["n"]
        s["by_channel"].setdefault(r["channel"], 0)
        s["by_channel"][r["channel"]] += r["n"]
    return s
