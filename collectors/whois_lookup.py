from datetime import datetime, timezone
from urllib.parse import quote

from collectors.common import CollectorFailure, collector, request_json
from targets import canonical_dns_name


@collector("WHOIS/RDAP")
def lookup(domain):
    domain = canonical_dns_name(domain)
    if not domain:
        raise ValueError("Invalid query domain")
    route = "rdap.org"
    data = request_json("GET", f"https://rdap.org/domain/{quote(domain, safe='')}", allowed_statuses=(404,))
    if data is None and domain.endswith(".de"):
        # DENIC documents this service even when bootstrap routing is unavailable.
        route = "rdap.denic.de"
        data = request_json("GET", f"https://rdap.denic.de/domain/{quote(domain, safe='')}", allowed_statuses=(404,))
    if data is None:
        raise CollectorFailure("rdap_unavailable", "Registration data was not available through the RDAP route (HTTP 404). This does not establish that the domain is unregistered or malicious.")
    if canonical_dns_name(data["ldhName"]) != domain:
        raise ValueError("Registration response does not match the query domain")
    dates = {event["eventAction"]: event["eventDate"] for event in data.get("events", [])}
    registrar = None
    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            vcard = entity.get("vcardArray", [])
            for entry in vcard[1] if len(vcard) > 1 else []:
                if entry[0] == "fn":
                    registrar = entry[3]
    registered = dates.get("registration")
    age = None
    if registered:
        try:
            registered_date = datetime.fromisoformat(registered.replace("Z", "+00:00"))
            age = (datetime.now(timezone.utc) - registered_date).days
            if age < 0:
                age = None
        except (ValueError, TypeError):
            pass
    return {"domain": data["ldhName"], "rdap_route": route,
            "age_note": None if age is not None else "A usable registration date was not disclosed; domain age remains unknown.",
            "registrar": registrar, "registered_on": registered,
            "expires_on": dates.get("expiration"), "domain_age_days": age,
            "nameservers": [ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")]}
