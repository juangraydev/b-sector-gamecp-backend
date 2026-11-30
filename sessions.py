import sqlite3
import time
from contextlib import closing
from pathlib import Path


def initialize(path: Path) -> None:
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("CREATE TABLE IF NOT EXISTS revoked_sessions (id TEXT PRIMARY KEY, expires INTEGER NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS used_challenges (id TEXT PRIMARY KEY, expires INTEGER NOT NULL)")
        conn.execute(
            """CREATE TABLE IF NOT EXISTS account_attempts (
                username TEXT NOT NULL, operation TEXT NOT NULL, attempts INTEGER NOT NULL,
                expires INTEGER NOT NULL, PRIMARY KEY (username, operation)
            )"""
        )


def is_revoked(path: Path, session_id: str) -> bool:
    with closing(sqlite3.connect(path)) as conn:
        return conn.execute("SELECT 1 FROM revoked_sessions WHERE id = ?", (session_id,)).fetchone() is not None


def revoke(path: Path, session_id: str, expires: int) -> None:
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DELETE FROM revoked_sessions WHERE expires <= ?", (int(time.time()),))
        conn.execute("INSERT OR IGNORE INTO revoked_sessions (id, expires) VALUES (?, ?)", (session_id, expires))


def is_challenge_used(path: Path, challenge_id: str) -> bool:
    with closing(sqlite3.connect(path)) as conn:
        return conn.execute("SELECT 1 FROM used_challenges WHERE id = ?", (challenge_id,)).fetchone() is not None


def consume_challenge(path: Path, challenge_id: str, expires: int) -> bool:
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DELETE FROM used_challenges WHERE expires <= ?", (int(time.time()),))
        result = conn.execute("INSERT OR IGNORE INTO used_challenges (id, expires) VALUES (?, ?)", (challenge_id, expires))
        return result.rowcount == 1


def account_attempt(path: Path, username: str, operation: str) -> int:
    now = int(time.time())
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM account_attempts WHERE expires <= ?", (now,))
        row = conn.execute(
            "SELECT attempts, expires FROM account_attempts WHERE username = ? AND operation = ?",
            (username, operation),
        ).fetchone()
        if row and row[0] >= 5:
            return max(1, row[1] - now)
        if row:
            conn.execute(
                "UPDATE account_attempts SET attempts = attempts + 1 WHERE username = ? AND operation = ?",
                (username, operation),
            )
        else:
            conn.execute(
                "INSERT INTO account_attempts (username, operation, attempts, expires) VALUES (?, ?, 1, ?)",
                (username, operation, now + 900),
            )
        return 0
