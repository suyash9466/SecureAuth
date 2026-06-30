import secrets
import time
from datetime import datetime, timezone
import jwt
from flask import Blueprint, request, jsonify, g, current_app
import audit
from database import get_db
from crypto import (hash_password, verify_password, password_meets_policy,
                    generate_totp_secret, verify_totp, totp_uri)
from tokens import (issue_access_token, issue_refresh_token,
                    decode_refresh_token, revoke_refresh_token)
from decorators import require_auth

auth_bp = Blueprint("auth", __name__)

# Helper functions for login attempt tracking and lockout

def _is_locked(username: str, db) -> tuple[bool, float]:
    row = db.execute(
        "SELECT count, locked_until FROM login_attempts WHERE username=?",
        (username,)
    ).fetchone()
    if row and row["locked_until"] and time.time() < row["locked_until"]:
        return True, row["locked_until"]
    return False, 0.0

def _record_failure(username: str, db):
    row   = db.execute(
        "SELECT count FROM login_attempts WHERE username=?", (username,)
    ).fetchone()
    count = (row["count"] if row else 0) + 1
    limit = current_app.config["MAX_LOGIN_ATTEMPTS"]
    locked_until = (time.time() + current_app.config["LOCKOUT_SECONDS"]
                    if count >= limit else None)
    db.execute(
        "INSERT OR REPLACE INTO login_attempts (username, count, locked_until)"
        " VALUES (?, ?, ?)",
        (username, count, locked_until)
    )
    db.commit()


def _clear_failures(username: str, db):
    db.execute("DELETE FROM login_attempts WHERE username=?", (username,))
    db.commit()

# Registration

@auth_bp.post("/register")
def register():
    data     = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    email    = (data.get("email")    or "").strip().lower()
    password =  data.get("password") or ""
    role     =  data.get("role", "user")

    if role not in ("user", "manager"):
        role = "user"

    if not username or not email or not password:
        return jsonify({"error": "username, email, and password are required"}), 400

    if not password_meets_policy(password):
        return jsonify({"error": (
            "Password must be at least 10 characters and include "
            "uppercase, lowercase, a digit, and a symbol (!@#$%^&*())"
        )}), 400

    salt       = secrets.token_hex(16)
    pw_hash    = hash_password(password, salt)
    mfa_secret = generate_totp_secret()
    uid        = secrets.token_hex(8)

    import sqlite3
    try:
        db = get_db()
        db.execute(
            """INSERT INTO users
               (id, username, email, pw_hash, pw_salt, role,
                mfa_secret, mfa_enabled, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (uid, username, email, pw_hash, salt, role,
             mfa_secret, 0, datetime.now(timezone.utc).isoformat())
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username or email is already taken"}), 409

    audit.log("user_registered", user=username, ip=request.remote_addr, role=role)

    return jsonify({
        "message":    "Account created successfully",
        "mfa_secret": mfa_secret,
        "mfa_uri":    totp_uri(username, mfa_secret),
    }), 201

# Login (Step 1: credentials) — if MFA enabled, returns a short-lived MFA challenge token instead of full tokens

@auth_bp.post("/login")
def login():
    data     = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    password =  data.get("password") or ""
    ip       = request.remote_addr
    db       = get_db()

    locked, until = _is_locked(username, db)
    if locked:
        wait = int(until - time.time())
        audit.log("login_locked", user=username, ip=ip)
        return jsonify({"error": f"Account locked. Try again in {wait} seconds."}), 429

    user = db.execute(
        "SELECT * FROM users WHERE username=? AND is_active=1", (username,)
    ).fetchone()

    if not user or not verify_password(password, user["pw_salt"], user["pw_hash"]):
        _record_failure(username, db)
        audit.log("login_failed", user=username, ip=ip, reason="bad_credentials")
        return jsonify({"error": "Invalid username or password"}), 401

    _clear_failures(username, db)

    # If MFA is enabled, issue a short-lived MFA challenge token instead of full tokens
    if user["mfa_enabled"]:
        mfa_token = jwt.encode(
            {"sub": user["id"], "type": "mfa_challenge",
             "exp": int(time.time()) + 300},
            current_app.config["SECRET_KEY"],
            algorithm="HS256"
        )
        audit.log("mfa_challenge_issued", user=username, ip=ip)
        return jsonify({"mfa_required": True, "mfa_token": mfa_token})

    audit.log("login_success", user=username, ip=ip, role=user["role"])
    return jsonify({
        "access_token":  issue_access_token(dict(user)),
        "refresh_token": issue_refresh_token(dict(user)),
        "user": {"id": user["id"], "username": user["username"], "role": user["role"]},
    })

# Login (Step 2: MFA verification) — verifies TOTP code and issues tokens if valid

@auth_bp.post("/mfa/verify")
def mfa_verify():
    data      = request.get_json(silent=True) or {}
    mfa_token = data.get("mfa_token") or ""
    totp_code = data.get("totp_code") or ""
    ip        = request.remote_addr

    try:
        payload = jwt.decode(
            mfa_token,
            current_app.config["SECRET_KEY"],
            algorithms=["HS256"]
        )
        if payload.get("type") != "mfa_challenge":
            raise jwt.InvalidTokenError
    except jwt.InvalidTokenError:
        return jsonify({"error": "Invalid or expired MFA session"}), 401

    db   = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE id=?", (payload["sub"],)
    ).fetchone()
    if not user:
        return jsonify({"error": "User not found"}), 404

    if not verify_totp(user["mfa_secret"], totp_code):
        audit.log("mfa_failed", user=user["username"], ip=ip)
        return jsonify({"error": "Invalid TOTP code"}), 401

    audit.log("login_success_mfa", user=user["username"], ip=ip, role=user["role"])
    return jsonify({
        "access_token":  issue_access_token(dict(user)),
        "refresh_token": issue_refresh_token(dict(user)),
        "user": {"id": user["id"], "username": user["username"], "role": user["role"]},
    })

# MFA Setup (for users to view their secret and QR code) — requires authentication

@auth_bp.get("/mfa/setup")
@require_auth
def mfa_setup():
    db   = get_db()
    user = db.execute(
        "SELECT username, mfa_secret, mfa_enabled FROM users WHERE id=?",
        (g.current_user["sub"],)
    ).fetchone()
    return jsonify({
        "mfa_enabled": bool(user["mfa_enabled"]),
        "mfa_secret":  user["mfa_secret"],
        "mfa_uri":     totp_uri(user["username"], user["mfa_secret"]),
    })

# MFA Enable (verifies TOTP code and enables MFA for the user) — requires authentication

@auth_bp.post("/mfa/enable")
@require_auth
def mfa_enable():
    data      = request.get_json(silent=True) or {}
    totp_code = data.get("totp_code") or ""
    db        = get_db()
    user      = db.execute(
        "SELECT * FROM users WHERE id=?", (g.current_user["sub"],)
    ).fetchone()

    if not verify_totp(user["mfa_secret"], totp_code):
        return jsonify({"error": "Invalid TOTP code — make sure you scanned the secret first"}), 400

    db.execute("UPDATE users SET mfa_enabled=1 WHERE id=?", (user["id"],))
    db.commit()
    audit.log("mfa_enabled", user=user["username"], ip=request.remote_addr)
    return jsonify({"message": "MFA successfully enabled"})

# Token Refresh — accepts a valid refresh token, issues a new access token and refresh token pair, and revokes the old refresh token

@auth_bp.post("/refresh")
def refresh():
    data  = request.get_json(silent=True) or {}
    token = data.get("refresh_token") or ""

    try:
        payload = decode_refresh_token(token)
    except jwt.InvalidTokenError:
        return jsonify({"error": "Invalid refresh token"}), 401

    db  = get_db()
    row = db.execute(
        "SELECT * FROM refresh_tokens WHERE jti=? AND revoked=0", (payload["jti"],)
    ).fetchone()
    if not row or time.time() > row["expires_at"]:
        return jsonify({"error": "Refresh token has expired or been revoked"}), 401

    user = db.execute(
        "SELECT * FROM users WHERE id=?", (payload["sub"],)
    ).fetchone()
    if not user:
        return jsonify({"error": "User not found"}), 404

    # Revoke the old refresh token and issue new tokens
    revoke_refresh_token(payload["jti"])
    audit.log("token_refreshed", user=user["username"], ip=request.remote_addr)

    return jsonify({
        "access_token":  issue_access_token(dict(user)),
        "refresh_token": issue_refresh_token(dict(user)),
    })

# Logout

@auth_bp.post("/logout")
@require_auth
def logout():
    data  = request.get_json(silent=True) or {}
    token = data.get("refresh_token") or ""

    try:
        payload = decode_refresh_token(token)
        revoke_refresh_token(payload["jti"])
    except Exception:
        pass  # Even if the token is invalid, we still want to log the user out of the current session

    audit.log("logout", user=g.current_user["username"], ip=request.remote_addr)
    return jsonify({"message": "Logged out successfully"})
