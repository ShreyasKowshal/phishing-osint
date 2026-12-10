"""Request guard shared by opt-in audits and pilot evidence collection."""
import time
from time import monotonic, sleep
from urllib.parse import urlsplit

import requests


LOOKUP_HOSTS = {"cloudflare-dns.com", "api.abuseipdb.com", "www.virustotal.com",
                "safebrowsing.googleapis.com", "rdap.org", "rdap.denic.de", "crt.sh"}


def traced_request(request, trace, *, vt_interval=0):
    """Record only safe metadata and block fresh scan requests before sending."""
    last_vt_request = None
    def send(method, url, **kwargs):
        nonlocal last_vt_request
        host = urlsplit(url).hostname
        method = method.upper()
        allowed = (urlsplit(url).scheme == "https" and host in LOOKUP_HOSTS and
                   (method == "GET" or
                    (method == "POST" and host == "safebrowsing.googleapis.com")))
        entry = {"method": method, "host": host if host in LOOKUP_HOSTS else "other"}
        trace.append(entry)
        if not allowed:
            entry["blocked"] = True
            raise requests.RequestException("Request is outside the lookup-only audit.")
        if host == "www.virustotal.com" and vt_interval:
            if last_vt_request is not None:
                remaining = vt_interval - (monotonic() - last_vt_request)
                if remaining > 0:
                    sleep(remaining)
            last_vt_request = monotonic()
        started = time.perf_counter()
        try:
            response = request(method, url, **kwargs)
            entry["http_status"] = response.status_code
            return response
        except requests.RequestException as error:
            entry["failure"] = ("timeout" if isinstance(error, requests.Timeout)
                                else "connection_error")
            raise
        finally:
            entry["elapsed_seconds"] = round(time.perf_counter() - started, 3)
    return send
