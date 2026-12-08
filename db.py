#!/usr/bin/env python3
"""SQLite storage for the Bug Bounty Recon Toolkit: targets, runs."""
import json
import sqlite3
from pathlib import Path

import recon

DB_PATH = Path(__file__).parent / "recon.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """CREATE TABLE IF NOT EXISTS targets (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               target TEXT UNIQUE NOT NULL,
               added_at TEXT NOT NULL)"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS runs (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               target_id INTEGER NOT NULL,
               checked_at TEXT NOT NULL,
               subdomains_json TEXT, open_ports_json TEXT,
               fingerprint_json TEXT, wayback_json TEXT)"""
    )
    conn.commit()
    return conn


def add_target(target, path=None):
    conn = get_db(path)
    cur = conn.execute(
        "INSERT OR IGNORE INTO targets (target, added_at) VALUES (?, ?)",
        (target, recon._now()),
    )
    conn.commit()
    target_id = cur.lastrowid
    if target_id == 0:
        row = conn.execute("SELECT id FROM targets WHERE target = ?",
                           (target,)).fetchone()
        target_id = row["id"]
    conn.close()
    return target_id


def list_targets(path=None):
    conn = get_db(path)
    rows = conn.execute("SELECT * FROM targets ORDER BY id").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_target(target_id, path=None):
    conn = get_db(path)
    row = conn.execute("SELECT * FROM targets WHERE id = ?",
                       (target_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def save_run(target_id, result, path=None):
    conn = get_db(path)
    cur = conn.execute(
        """INSERT INTO runs (target_id, checked_at, subdomains_json,
               open_ports_json, fingerprint_json, wayback_json)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (target_id, result["checked_at"],
         json.dumps(result["subdomains"]),
         json.dumps(result["open_ports"]),
         json.dumps(result["fingerprint"]),
         json.dumps(result["wayback_urls"])),
    )
    run_id = cur.lastrowid
    conn.commit()
    conn.close()
    return run_id


def _decode(row):
    run = dict(row)
    run["subdomains"] = json.loads(row["subdomains_json"] or "[]")
    run["open_ports"] = json.loads(row["open_ports_json"] or "[]")
    run["fingerprint"] = json.loads(row["fingerprint_json"] or "null")
    run["wayback_urls"] = json.loads(row["wayback_json"] or "[]")
    return run


def list_runs(target_id=None, limit=20, path=None):
    conn = get_db(path)
    if target_id is None:
        rows = conn.execute(
            "SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM runs WHERE target_id = ? ORDER BY id DESC LIMIT ?",
            (target_id, limit)).fetchall()
    conn.close()
    return [_decode(r) for r in rows]


def get_run(run_id, path=None):
    conn = get_db(path)
    row = conn.execute("SELECT * FROM runs WHERE id = ?",
                       (run_id,)).fetchone()
    conn.close()
    return _decode(row) if row else None
