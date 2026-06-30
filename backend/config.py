import os
import secrets

def _load_or_create_key(env_var: str, key_file: str) -> str:
    """
    Loads a secret key from an environment variable or a file, or creates it if it doesn't exist.
    """
    val = os.environ.get(env_var)
    if val:
        return val

    base_dir = os.path.dirname(__file__)
    path = os.path.join(base_dir, key_file)

    if os.path.exists(path):
        with open(path) as f:
            stored = f.read().strip()
        if stored:
            return stored

    new_key = secrets.token_hex(32)
    with open(path, "w") as f:
        f.write(new_key)
    return new_key

class Config:
    SECRET_KEY     = _load_or_create_key("SECRET_KEY",     ".secret_key")
    REFRESH_SECRET = _load_or_create_key("REFRESH_SECRET", ".refresh_secret")

    ACCESS_TOKEN_EXP   = 15 * 60         # 15 minutes
    REFRESH_TOKEN_EXP  = 7 * 24 * 3600  # 7 days
    MAX_LOGIN_ATTEMPTS = 5
    LOCKOUT_SECONDS    = 300             # 5 minutes

    DB_PATH  = os.path.join(os.path.dirname(__file__), "auth.db")
    LOG_PATH = os.path.join(os.path.dirname(__file__), "audit.log")
