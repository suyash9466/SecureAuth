import json
import logging
from datetime import datetime, timezone
from config import Config

# Simple JSON-based audit logger

_logger = logging.getLogger("secureauth.audit")
_logger.setLevel(logging.INFO)
_handler = logging.FileHandler(Config.LOG_PATH)
_handler.setFormatter(logging.Formatter("%(message)s"))
_logger.addHandler(_handler)

def log(event: str, user: str = "anonymous", ip: str = "-", **extra) -> dict:
    """
    Logs an event to the audit log file with a timestamp, user, IP, and any extra details.
    """
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event":     event,
        "user":      user,
        "ip":        ip,
        **extra,
    }
    _logger.info(json.dumps(entry))
    return entry
