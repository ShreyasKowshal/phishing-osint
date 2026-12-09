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


def api_key(name):
    return os.getenv(name, "").strip()
