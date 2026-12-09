import requests

def lookup(domain: str) -> dict:
    try:
        response = requests.get(
            f"https://rdap.org/domain/{domain}",
            timeout=10
        )

        if response.status_code != 200:
            return {
                "error": "Failed to fetch WHOIS data",
                "status_code": response.status_code
            }

        data = response.json()

        # Extract registration dates
        events = data.get("events", [])
        dates = {}
        for event in events:
            action = event.get("eventAction")
            date = event.get("eventDate")
            if action and date:
                dates[action] = date

        # Extract nameservers
        nameservers = [
            ns.get("ldhName", "")
            for ns in data.get("nameservers", [])
        ]

        # Extract registrar
        entities = data.get("entities", [])
        registrar = None
        for entity in entities:
            roles = entity.get("roles", [])
            if "registrar" in roles:
                vcard = entity.get("vcardArray", [])
                if vcard and len(vcard) > 1:
                    for entry in vcard[1]:
                        if entry[0] == "fn":
                            registrar = entry[3]

        registered_on = dates.get("registration")
        expires_on = dates.get("expiration")

        # Calculate domain age in days
        domain_age_days = None
        if registered_on:
            from datetime import datetime, timezone
            try:
                reg_date = datetime.fromisoformat(registered_on.replace("Z", "+00:00"))
                now = datetime.now(timezone.utc)
                domain_age_days = (now - reg_date).days
            except:
                pass

        return {
            "source": "WHOIS/RDAP",
            "domain": data.get("ldhName"),
            "registrar": registrar,
            "registered_on": registered_on,
            "expires_on": expires_on,
            "domain_age_days": domain_age_days,
            "nameservers": nameservers
        }

    except requests.exceptions.Timeout:
        return {"error": "WHOIS lookup timed out"}
    except Exception as e:
        return {"error": f"Unexpected error: {str(e)}"}