import secrets
import time
import jwt
from flask import current_app, g
from database import get_db

def issue_access_token(user: dict) -> str:
    """Issue a new access token for the given user. Short-lived (15 minutes) and contains user info for authorization checks. 
    No server-side tracking needed since it's stateless and has a short lifespan — just validate the signature and expiration on each request.
    """
    payload = {
        "sub":      user["id"],
        "username": user["username"],
        "role":     user["role"],
        "iat":      int(time.time()),
        "exp":      int(time.time()) + current_app.config["ACCESS_TOKEN_EXP"],
        "type":     "access",
    }
    return jwt.encode(payload, current_app.config["SECRET_KEY"], algorithm="HS256")

def issue_refresh_token(user: dict) -> str:
    """Issue a new refresh token for the given user. Longer-lived (7 days) and stored in the database with a unique JTI for revocation.
    Requires server-side tracking to allow revocation and to check expiration. The JTI is a unique identifier for the token, 
    stored in the database along with the user ID and expiration time. On token refresh, 
    the JTI is checked against the database to ensure it's valid and not revoked before issuing a new access token. 
    Revoked tokens are marked in the database and cannot be reused.
    """
    jti = secrets.token_hex(16)
    exp = time.time() + current_app.config["REFRESH_TOKEN_EXP"]

    db = get_db()
    db.execute(
        "INSERT INTO refresh_tokens (jti, user_id, expires_at) VALUES (?, ?, ?)",
        (jti, user["id"], exp)
    )
    db.commit()

    payload = {
        "sub":  user["id"],
        "jti":  jti,
        "iat":  int(time.time()),
        "exp":  int(exp),
        "type": "refresh",
    }
    return jwt.encode(payload, current_app.config["REFRESH_SECRET"], algorithm="HS256")

def decode_access_token(token: str) -> dict:
    """Decode and validate an access token. Raises jwt exceptions on failure. Returns the token payload (user info) on success.
    Since access tokens are stateless, we just need to verify the signature and check the expiration"""
    payload = jwt.decode(
        token,
        current_app.config["SECRET_KEY"],
        algorithms=["HS256"]
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("Wrong token type")
    return payload

def decode_refresh_token(token: str) -> dict:
    """Decode and validate a refresh token. Raises jwt exceptions on failure."""
    payload = jwt.decode(
        token,
        current_app.config["REFRESH_SECRET"],
        algorithms=["HS256"]
    )
    if payload.get("type") != "refresh":
        raise jwt.InvalidTokenError("Wrong token type")
    return payload


def revoke_refresh_token(jti: str):
    """Mark a refresh token as revoked so it can never be reused."""
    db = get_db()
    db.execute("UPDATE refresh_tokens SET revoked=1 WHERE jti=?", (jti,))
    db.commit()
