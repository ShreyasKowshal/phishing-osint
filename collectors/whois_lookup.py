from datetime import datetime, timezone

from collectors.common import collector, request_json


@collector("WHOIS/RDAP")
def lookup(domain):
    data = request_json("GET", f"https://rdap.org/domain/{domain}")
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
    return {"domain": data["ldhName"], "registrar": registrar, "registered_on": registered,
            "expires_on": dates.get("expiration"), "domain_age_days": age,
            "nameservers": [ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")]}
