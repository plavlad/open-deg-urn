"""SQLite storage layer with strict separation between Voter Registry (Auth) and Electronic Urn."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS elections (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    candidates_json TEXT NOT NULL,
    election_pk_hex TEXT NOT NULL,
    urn_sign_pk_hex TEXT NOT NULL,
    urn_sign_sk_hex TEXT NOT NULL,
    rsa_n_hex TEXT NOT NULL,
    rsa_e_hex TEXT NOT NULL,
    rsa_d_hex TEXT NOT NULL,
    threshold INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('OPEN', 'CLOSED')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS trustees (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    election_id TEXT NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
    trustee_index INTEGER NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    share_hex TEXT NOT NULL,
    public_key_hex TEXT NOT NULL,
    UNIQUE(election_id, trustee_index)
);

-- Contour 1: Mock ESIA / Personal Account (identity + voted flag ONLY, zero link to ballot)
CREATE TABLE IF NOT EXISTS voters (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    election_id TEXT NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
    login TEXT NOT NULL,
    full_name TEXT NOT NULL,
    snils_masked TEXT NOT NULL,
    passcode TEXT NOT NULL,
    has_voted INTEGER NOT NULL DEFAULT 0,
    voted_at TEXT,
    UNIQUE(election_id, login)
);

-- Anti-double-spend registry for unblinded anonymous tokens
CREATE TABLE IF NOT EXISTS spent_tokens (
    token_hash TEXT PRIMARY KEY,
    election_id TEXT NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
    accepted_at TEXT NOT NULL
);

-- Contour 2: Public Electronic Urn (anonymous encrypted ballots ONLY, zero link to voter)
CREATE TABLE IF NOT EXISTS ballots (
    seq_index INTEGER NOT NULL,
    election_id TEXT NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
    ballot_hash TEXT NOT NULL,
    ballot_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (election_id, seq_index),
    UNIQUE (election_id, ballot_hash)
);

CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    election_id TEXT NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
    ballot_count INTEGER NOT NULL,
    merkle_root TEXT NOT NULL,
    prev_snapshot_hash TEXT NOT NULL,
    snapshot_hash TEXT NOT NULL,
    signature_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tally_results (
    election_id TEXT PRIMARY KEY REFERENCES elections(id) ON DELETE CASCADE,
    merkle_root TEXT NOT NULL,
    ballot_count INTEGER NOT NULL,
    counts_json TEXT NOT NULL,
    a_sums_json TEXT NOT NULL,
    b_sums_json TEXT NOT NULL,
    partials_json TEXT NOT NULL,
    published_at TEXT NOT NULL
);

-- Reversible backup table for educational tamper-simulation demos
CREATE TABLE IF NOT EXISTS tamper_backups (
    election_id TEXT PRIMARY KEY REFERENCES elections(id) ON DELETE CASCADE,
    backup_json TEXT NOT NULL,
    tamper_kind TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def init_db(db_path: str | Path) -> Path:
    """Ensure parent directory exists and initialize SQLite schema."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.commit()
    return path


@contextmanager
def get_conn(db_path: str | Path) -> Iterator[sqlite3.Connection]:
    """Yield a SQLite connection with Row factory and foreign keys enabled."""
    conn = sqlite3.connect(db_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def default_db_path() -> Path:
    return Path(os.environ.get("DB_PATH", "data/deg_urn.sqlite3"))
