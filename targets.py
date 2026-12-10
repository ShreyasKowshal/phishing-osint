"""Normalize public HTTP targets using a bundled Public Suffix List snapshot."""
from ipaddress import ip_address
import re
from urllib.parse import urlsplit, urlunsplit

import idna
from pydantic import HttpUrl, TypeAdapter
import tldextract

_http_url = TypeAdapter(HttpUrl)
# No first-request network fetch or cache writes outside the project.
_suffixes = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def public_ip(value):
    address = ip_address(value)
    return address.is_global and not address.is_multicast


def canonical_dns_name(value, *, allow_wildcard=False):
    """Normalize a recorded DNS name without resolving it or assuming ownership."""
    if not isinstance(value, str):
        return None
    value = value.strip().rstrip(".")
    wildcard = value.startswith("*.") and allow_wildcard
    if wildcard:
        value = value[2:]
    if not value or "*" in value:
        return None
    try:
        normalized = idna.encode(value, uts46=True, std3_rules=True).decode("ascii").lower()
    except (idna.IDNAError, UnicodeError):
        return None
    return "*." + normalized if wildcard else normalized


def certificate_name_matches(name, hostname):
    name = canonical_dns_name(name, allow_wildcard=True)
    hostname = canonical_dns_name(hostname)
    if not name or not hostname:
        return False
    if not name.startswith("*."):
        return name == hostname
    suffix = name[2:]
    return hostname.endswith("." + suffix) and hostname.count(".") == suffix.count(".") + 1


def normalize_url(value):
    if not isinstance(value, str):
        raise ValueError("Enter an HTTP or HTTPS URL.")
    value = value.strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in value) or "\\" in value:
        raise ValueError("URLs cannot contain control characters or backslashes.")
    # A pasted hostname (possibly with a port/path/query) defaults to HTTPS.
    # Match only a leading scheme: query strings may themselves contain URLs.
    if value.startswith("//"):
        value = "https:" + value
    elif not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value):
        value = "https://" + value
    parsed = urlsplit(value)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Enter a complete HTTP or HTTPS URL with a hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing embedded credentials are not accepted.")
    hostname = parsed.hostname.rstrip(".")
    try:
        address = ip_address(hostname)
    except ValueError:
        hostname = idna.encode(hostname, uts46=True, std3_rules=True).decode("ascii").lower()
        extracted = _suffixes(hostname)
        if not extracted.suffix or not extracted.domain:
            raise ValueError("Use a public hostname with a recognized domain suffix.")
        authority = hostname
    else:
        if not public_ip(str(address)):
            raise ValueError("Only public IP targets are supported.")
        authority = f"[{address}]" if address.version == 6 else str(address)
    if parsed.port is not None:
        authority += f":{parsed.port}"
    normalized = urlunsplit((parsed.scheme.lower(), authority, parsed.path or "/", parsed.query, ""))
    return str(_http_url.validate_python(normalized))


def target_details(url):
    hostname = urlsplit(url).hostname
    try:
        address = ip_address(hostname)
    except ValueError:
        return hostname, _suffixes(hostname).top_domain_under_public_suffix, None
    return hostname, None, str(address)
