import sqlite3
import secrets
from datetime import datetime, timezone
from flask import g
from config import Config
from crypto import hash_password, generate_totp_secret

def get_db():
    """Get a database connection for the current request, creating it if necessary.
    Uses Flask's `g` object to store the connection for reuse within the same request."""
    if "db" not in g:
        g.db = sqlite3.connect(Config.DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
    return g.db

def close_db(exc=None):
    """Close the database connection at the end of the request if it exists."""
    db = g.pop("db", None)
    if db:
        db.close()

def init_db():
    """Initialize the database with required tables and seed data."""
    with sqlite3.connect(Config.DB_PATH) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id           TEXT PRIMARY KEY,
            username     TEXT UNIQUE NOT NULL,
            email        TEXT UNIQUE NOT NULL,
            pw_hash      TEXT NOT NULL,
            pw_salt      TEXT NOT NULL,
            role         TEXT NOT NULL DEFAULT 'user',
            mfa_secret   TEXT,
            mfa_enabled  INTEGER NOT NULL DEFAULT 0,
            created_at   TEXT NOT NULL,
            is_active    INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS login_attempts (
            username     TEXT PRIMARY KEY,
            count        INTEGER NOT NULL DEFAULT 0,
            locked_until REAL
        );

        CREATE TABLE IF NOT EXISTS refresh_tokens (
            jti        TEXT PRIMARY KEY,
            user_id    TEXT NOT NULL,
            expires_at REAL NOT NULL,
            revoked    INTEGER NOT NULL DEFAULT 0
        );
        """)

        # Seed admin user if not exists
        exists = db.execute(
            "SELECT id FROM users WHERE username='admin'"
        ).fetchone()

        if not exists:
            salt       = secrets.token_hex(16)
            pw_hash    = hash_password("Admin@12345", salt)
            mfa_secret = generate_totp_secret()
            uid        = secrets.token_hex(8)
            db.execute(
                """INSERT INTO users
                   (id, username, email, pw_hash, pw_salt, role,
                    mfa_secret, mfa_enabled, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (uid, "admin", "admin@secure.local",
                 pw_hash, salt, "admin",
                 mfa_secret, 0,
                 datetime.now(timezone.utc).isoformat())
            )
            db.commit()
