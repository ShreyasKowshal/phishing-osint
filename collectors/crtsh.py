from collectors.common import collector, request_json
from targets import canonical_dns_name

CERTIFICATE_DETAIL_LIMIT = 20
CERTIFICATE_NAME_LIMIT = 20


@collector("crt.sh")
def check_domain(domain):
    data = request_json("GET", "https://crt.sh/", params={"q": domain, "output": "json"},
                        retry_gateway_error=True,
                        headers={"User-Agent": "phishing-osint/0.2"})
    if not isinstance(data, list):
        raise ValueError("Invalid certificate response")
    unique = {}
    for entry in data:
        identifier = entry["id"]
        if isinstance(identifier, bool) or not str(identifier).isdigit():
            raise ValueError("Invalid crt.sh entry ID")
        identifier = str(int(identifier))
        if identifier == "0":
            raise ValueError("Invalid crt.sh entry ID")
        names = set()
        for value in (entry.get("name_value") or "", entry.get("common_name") or ""):
            for name in value.splitlines():
                normalized = canonical_dns_name(name, allow_wildcard=True)
                if normalized:
                    names.add(normalized)
        if identifier in unique:
            unique[identifier]["names"].update(names)
        else:
            unique[identifier] = {**entry, "names": names, "id": identifier}
    unique = list(unique.values())
    issuers = sorted({entry["issuer_name"] for entry in unique if entry.get("issuer_name")})
    dates = sorted(entry["not_before"] for entry in unique if entry.get("not_before"))
    details = []
    for entry in sorted(unique, key=lambda item: (item.get("not_before") or "", int(item["id"])), reverse=True)[:CERTIFICATE_DETAIL_LIMIT]:
        names = sorted(entry["names"])
        details.append({"id": entry["id"], "dns_names": names[:CERTIFICATE_NAME_LIMIT],
                        "names_truncated": len(names) > CERTIFICATE_NAME_LIMIT,
                        "issuer": entry.get("issuer_name"), "not_before": entry.get("not_before"),
                        "not_after": entry.get("not_after")})
    return {"query_domain": domain, "certificates_found": len(unique), "issuers": issuers[:5],
            "earliest_cert": dates[0] if dates else None, "certificates": details,
            "details_truncated": len(unique) > CERTIFICATE_DETAIL_LIMIT,
            "detail_limit": CERTIFICATE_DETAIL_LIMIT, "name_limit": CERTIFICATE_NAME_LIMIT}
