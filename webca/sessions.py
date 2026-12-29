"""Server-side login sessions.

The browser's signed cookie only carries a random session ID; whether that ID is
still good is decided here. That is what makes sign-out and password changes
effective immediately, even against a copied cookie.

Rows live in the same SQLite database as the cert mirror so sessions can survive
a restart (on_restart: keep/persist). Only a SHA-256 of each ID is stored, so a
leaked database or backup does not contain usable session IDs.
"""
import hashlib
import os
import secrets
import sqlite3
import time
from contextlib import closing

SCHEMA = """
CREATE TABLE IF NOT EXISTS web_sessions (
    id_hash    TEXT PRIMARY KEY,
    cred_tag   TEXT NOT NULL,      -- fingerprint of the password hash signed in with
    instance   TEXT NOT NULL,      -- process start token (for on_restart: relogin)
    created_at REAL NOT NULL,
    last_seen  REAL NOT NULL
);
"""

# Avoid a database write on every single request.
TOUCH_INTERVAL = 30


def _digest(value):
    return hashlib.sha256((value or "").encode()).hexdigest()


class SessionStore:
    def __init__(self, db_path):
        self.db_path = db_path
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with closing(self._conn()) as conn, conn:
            conn.executescript(SCHEMA)

    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def create(self, password_hash, instance):
        """Create a session bound to `password_hash`; return its secret ID."""
        sid = secrets.token_urlsafe(32)
        now = time.time()
        with closing(self._conn()) as conn, conn:
            conn.execute(
                "INSERT INTO web_sessions(id_hash,cred_tag,instance,created_at,last_seen) "
                "VALUES(?,?,?,?,?)",
                (_digest(sid), _digest(password_hash), instance, now, now))
        return sid

    def validate(self, sid, password_hash, idle_seconds, max_seconds,
                 instance=None, touch=True):
        """Return True if `sid` is live. A session that fails any check is deleted.

        `instance`, when given, must match the process that created the session.
        `touch=False` checks without counting as user activity.
        """
        if not isinstance(sid, str) or not sid:
            return False
        key, now = _digest(sid), time.time()
        with closing(self._conn()) as conn:
            row = conn.execute("SELECT * FROM web_sessions WHERE id_hash=?", (key,)).fetchone()
            if row is None:
                return False
            ok = (secrets.compare_digest(row["cred_tag"], _digest(password_hash))
                  and now - row["last_seen"] <= idle_seconds
                  and now - row["created_at"] <= max_seconds
                  and (instance is None or row["instance"] == instance))
            try:
                with conn:
                    if not ok:
                        conn.execute("DELETE FROM web_sessions WHERE id_hash=?", (key,))
                    elif touch and now - row["last_seen"] >= TOUCH_INTERVAL:
                        conn.execute("UPDATE web_sessions SET last_seen=? WHERE id_hash=?",
                                     (now, key))
            except sqlite3.OperationalError:
                pass  # busy/read-only DB: the verdict above still stands
            return ok

    def revoke(self, sid):
        if not isinstance(sid, str) or not sid:
            return
        with closing(self._conn()) as conn, conn:
            conn.execute("DELETE FROM web_sessions WHERE id_hash=?", (_digest(sid),))

    def revoke_all(self):
        with closing(self._conn()) as conn, conn:
            conn.execute("DELETE FROM web_sessions")

    def purge(self, idle_seconds, max_seconds):
        """Drop rows that have already timed out."""
        now = time.time()
        with closing(self._conn()) as conn, conn:
            conn.execute("DELETE FROM web_sessions WHERE last_seen < ? OR created_at < ?",
                         (now - idle_seconds, now - max_seconds))
