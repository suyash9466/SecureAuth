import base64
import hashlib
import hmac
import re
import secrets
import struct
import time

# Password Hashing and Policy Enforcement

def hash_password(password: str, salt: str) -> str:
    """Hash a password using PBKDF2 with HMAC-SHA256, a salt, and 260,000 iterations.
    Returns a Base64-encoded hash string."""
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt.encode(), 260_000
    )
    return base64.b64encode(dk).decode()

def verify_password(password: str, salt: str, stored_hash: str) -> bool:
    """Verify a password by hashing it with the same salt and comparing to the stored hash.
    Uses hmac.compare_digest for timing-attack resistance."""
    candidate = hash_password(password, salt)
    return hmac.compare_digest(candidate, stored_hash)

def password_meets_policy(password: str) -> bool:
    """Check if the password meets the defined complexity requirements:
    - Minimum 10 characters
    - At least one uppercase letter
    - At least one lowercase letter
    - At least one digit
    - At least one special character from !@#$%^&*()"""
    return (
        len(password) >= 10
        and bool(re.search(r"[A-Z]", password))
        and bool(re.search(r"[a-z]", password))
        and bool(re.search(r"\d",    password))
        and bool(re.search(r"[!@#$%^&*()]", password))
    )

# TOTP (Time-Based One-Time Password) Generation and Verification

def generate_totp_secret() -> str:
    """Generate a random Base32-encoded TOTP secret."""
    return base64.b32encode(secrets.token_bytes(20)).decode()

def _hotp(secret: str, counter: int) -> str:
    """Compute an HMAC-based OTP value for the given counter. Used internally by TOTP."""
    key = base64.b32decode(secret.upper())
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code   = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % 10 ** 6).zfill(6)

def verify_totp(secret: str, token: str, window: int = 1) -> bool:
    """Verify a TOTP token by checking the current time step and adjacent steps (to allow for clock skew).
    The default window of 1 allows for a total of 3 valid time steps: current, previous, and next.
    """
    now = int(time.time()) // 30
    return any(
        hmac.compare_digest(_hotp(secret, now + step), token.strip())
        for step in range(-window, window + 1)
    )

def totp_uri(username: str, secret: str) -> str:
    """Build an otpauth:// URI for QR code / manual entry in authenticator apps."""
    return (
        f"otpauth://totp/SecureAuth:{username}"
        f"?secret={secret}&issuer=SecureAuth"
        f"&algorithm=SHA1&digits=6&period=30"
    )
