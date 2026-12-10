from ipaddress import ip_address

from collectors.common import CollectorFailure, collector, request_json, result

RECORD_TYPES = {"A": 1, "AAAA": 28, "MX": 15, "NS": 2, "TXT": 16}


@collector("Cloudflare DNS")
def lookup(hostname, root_domain=None):
    records, errors, queries = {}, {}, {}
    for record_type, numeric_type in RECORD_TYPES.items():
        name = hostname if record_type in {"A", "AAAA"} else root_domain or hostname
        queries[record_type] = name
        query = _query(name, record_type, numeric_type)
        if query["status"] != "completed":
            errors[record_type] = query["error"]
            records[record_type] = None
        else:
            records[record_type] = query["data"]["answers"]
    data = {"domain": hostname, "root_domain": root_domain, **records,
            "queries": queries, "record_errors": errors}
    data["has_mail_server"] = None if records["MX"] is None else any(
        record.split()[-1] != "." for record in records["MX"]
    )
    status = "completed" if not errors else "error" if len(errors) == len(RECORD_TYPES) else "partial"
    error = None if not errors else {"code": "dns_query_failed", "message": "One or more DNS queries failed; see record_errors."}
    return result("Cloudflare DNS", status, data, error)


@collector("Cloudflare DNS")
def _query(name, record_type, numeric_type):
    payload = request_json("GET", "https://cloudflare-dns.com/dns-query",
                           headers={"Accept": "application/dns-json"},
                           params={"name": name, "type": record_type})
    if type(payload["Status"]) is not int or not 0 <= payload["Status"] <= 15:
        raise ValueError("Invalid DNS response status")
    if payload["Status"] == 3:
        raise CollectorFailure("dns_nxdomain", "Resolver reported NXDOMAIN: the queried name did not exist at lookup time. Historical reputation may still apply.")
    if payload["Status"] != 0:
        raise CollectorFailure("dns_response_error", f"DNS query returned status {payload['Status']}.")
    answers = [entry["data"] for entry in payload.get("Answer", []) if entry["type"] == numeric_type]
    if record_type in {"A", "AAAA"}:
        version = 4 if record_type == "A" else 6
        if any(ip_address(address).version != version for address in answers):
            raise ValueError("Unexpected IP version")
        answers = [str(ip_address(address)) for address in answers]
    if any(not isinstance(answer, str) or not answer.strip() for answer in answers):
        raise ValueError("Invalid DNS answer")
    return {"answers": sorted(set(answers))}
