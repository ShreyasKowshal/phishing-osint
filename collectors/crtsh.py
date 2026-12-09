from collectors.common import collector, request_json


@collector("crt.sh")
def check_domain(domain):
    data = request_json("GET", "https://crt.sh/", params={"q": domain, "output": "json"},
                        headers={"User-Agent": "phishing-osint/0.2"})
    if not isinstance(data, list):
        raise ValueError("Invalid certificate response")
    unique = {entry["id"]: entry for entry in data}.values()
    issuers = sorted({entry["issuer_name"] for entry in unique if entry.get("issuer_name")})
    dates = sorted(entry["not_before"] for entry in unique if entry.get("not_before"))
    return {"certificates_found": len(unique), "issuers": issuers[:5], "earliest_cert": dates[0] if dates else None}
