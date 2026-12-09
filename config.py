"""Project configuration; credentials never belong in results or logs."""
import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
REQUEST_TIMEOUT = (3.05, 8)  # connect and read seconds, on every HTTP call
POLL_ATTEMPTS = 3
POLL_INTERVAL = 1
MAX_ASSOCIATED_IPS = 5
INVESTIGATION_WORKERS = 2
MAX_PENDING_INVESTIGATIONS = 50


def database_path():
    path = Path(os.getenv("PHISHING_OSINT_DB", "data/investigations.sqlite3"))
    return (BASE_DIR / path).resolve() if not path.is_absolute() else path.resolve()


def api_key(name):
    return os.getenv(name, "").strip()
