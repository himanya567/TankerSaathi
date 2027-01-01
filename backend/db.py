"""SQLite schema and connection helpers for TankerSaathi."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "tankersaathi.db"


def get_db_path() -> Path:
    env_path = os.environ.get("TANKERSAATHI_DB_PATH")
    return Path(env_path) if env_path else DEFAULT_DB_PATH


def get_conn(db_path: Path | None = None) -> sqlite3.Connection:
    path = db_path or get_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS zones (
            id                TEXT PRIMARY KEY,
            households        INTEGER NOT NULL,
            hospital          INTEGER NOT NULL DEFAULT 0,
            school            INTEGER NOT NULL DEFAULT 0,
            status            TEXT NOT NULL,
            reservePct        REAL NOT NULL,
            capacityL         INTEGER NOT NULL,
            burnLph           INTEGER NOT NULL,
            lastDeliveryMin   INTEGER NOT NULL,
            lastDeliveredL    INTEGER NOT NULL,
            reportTimeMin     INTEGER,
            pendingVerify     INTEGER NOT NULL DEFAULT 0,
            leakSuspect       INTEGER NOT NULL DEFAULT 0,
            lastReportByPhone TEXT,
            activeHouseholds  TEXT NOT NULL DEFAULT '[]'
        );

        CREATE TABLE IF NOT EXISTS households (
            id     TEXT PRIMARY KEY,
            zoneId TEXT NOT NULL,
            label  TEXT NOT NULL,
            phones TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS tankers (
            id           TEXT PRIMARY KEY,
            duneName     TEXT NOT NULL,
            nodeId       TEXT NOT NULL,
            capacityL    INTEGER NOT NULL,
            loadL        INTEGER NOT NULL,
            status       TEXT NOT NULL,
            targetZoneId TEXT,
            route        TEXT NOT NULL DEFAULT '[]',
            routeStep    INTEGER NOT NULL DEFAULT 0,
            etaMin       INTEGER NOT NULL DEFAULT 0,
            distanceKm   INTEGER NOT NULL DEFAULT 0,
            refilling    INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS deliveries (
            deliveryId   TEXT PRIMARY KEY,
            tankerId     TEXT NOT NULL,
            zoneId       TEXT NOT NULL,
            code         TEXT NOT NULL,
            expiresAtMin INTEGER NOT NULL,
            attemptsLeft INTEGER NOT NULL,
            locked       INTEGER NOT NULL DEFAULT 0,
            status       TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS road_states (
            edgeKey TEXT PRIMARY KEY,
            state   TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS flags (
            id          TEXT PRIMARY KEY,
            category    TEXT NOT NULL,   -- 'ghost' | 'misuse' | 'provisional'
            kind        TEXT,            -- 'misuse' | 'leak' | 'security'
            zoneId      TEXT NOT NULL,
            hhId        TEXT,
            phone       TEXT,
            tankerId    TEXT,
            expectedOtp TEXT,
            keyPressed  TEXT,
            reason      TEXT,
            t           INTEGER NOT NULL,
            status      TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            idx      INTEGER PRIMARY KEY,
            t        INTEGER NOT NULL,
            actor    TEXT NOT NULL,
            text     TEXT NOT NULL,
            prevHash TEXT NOT NULL,
            hash     TEXT NOT NULL
        );
        """
    )
    conn.commit()
