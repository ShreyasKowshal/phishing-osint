"""Request guard shared by opt-in audits and pilot evidence collection."""
import time
from urllib.parse import urlsplit

import requests


LOOKUP_HOSTS = {"cloudflare-dns.com", "api.abuseipdb.com", "www.virustotal.com",
                "safebrowsing.googleapis.com", "rdap.org", "rdap.denic.de", "crt.sh"}


def traced_request(request, trace):
    """Record only safe metadata and block fresh scan requests before sending."""
    def send(method, url, **kwargs):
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
