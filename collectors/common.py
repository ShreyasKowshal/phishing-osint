"""Shared result contract and failure isolation for intelligence providers."""
from datetime import datetime, timezone
from functools import wraps
from time import sleep

import requests

from config import REQUEST_TIMEOUT


class CollectorFailure(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def result(source, status="completed", data=None, error=None):
    return {"source": source, "status": status,
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "data": data if data is not None else {}, "error": error}


def unavailable(source, code, message, status="error", data=None):
    return result(source, status, data, {"code": code, "message": message})


def collector(source):
    """Never expose raw response bodies, request URLs, or exception details."""
    def decorate(function):
        @wraps(function)
        def wrapped(*args, **kwargs):
            try:
                data = function(*args, **kwargs)
                if isinstance(data, dict) and "collected_at" in data:
                    return data
                return result(source, data=data)
            except CollectorFailure as exc:
                return unavailable(source, exc.code, str(exc))
            except requests.Timeout:
                return unavailable(source, "timeout", "Provider request timed out.")
            except requests.RequestException:
                return unavailable(source, "connection_error", "Could not reach the provider.")
            except (ValueError, KeyError, TypeError, AttributeError, IndexError):
                return unavailable(source, "invalid_response", "Provider returned incomplete or invalid data.")
            except Exception:
                return unavailable(source, "unexpected_error", "Collector could not complete.")
        return wrapped
    return decorate


def request_json(method, url, *, allowed_statuses=(), retry_gateway_error=False, **kwargs):
    # Opt-in retry for read-only lookups. Never replay scan submissions or 429s.
    if retry_gateway_error and method.upper() != "GET":
        raise ValueError("Gateway retries require a GET lookup")
    for attempt in range(2 if retry_gateway_error else 1):
        response = requests.request(method, url, timeout=REQUEST_TIMEOUT, **kwargs)
        if response.status_code in allowed_statuses:
            return None
        if retry_gateway_error and attempt == 0 and response.status_code in (502, 503, 504):
            sleep(1)
            continue
        break
    if response.status_code == 429:
        raise CollectorFailure("rate_limited", "Provider rate limit reached; retry later.")
    if response.status_code in (401, 403):
        raise CollectorFailure("authentication_error", "Provider rejected the configured credentials or access level.")
    if not 200 <= response.status_code < 300:
        raise CollectorFailure("http_error", f"Provider returned HTTP {response.status_code}.")
    return response.json()


def require_key(name):
    from config import api_key
    value = api_key(name)
    if not value:
        raise CollectorFailure("missing_api_key", f"Configure {name} to enable this source.")
    return value


def nonnegative_int(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("Expected a nonnegative integer")
    return value
