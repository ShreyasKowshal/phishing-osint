"""Evidence-backed graph and contextual joins; never changes a saved risk score."""
import hashlib
from ipaddress import ip_address
from urllib.parse import urlsplit

from targets import canonical_dns_name, certificate_name_matches, public_ip

CORRELATION_VERSION = "1.0"
MAX_GRAPH_NODES = 80
MAX_GRAPH_EDGES = 160
HISTORY_COMPARISON_LIMIT = 200
LIMITATIONS = [
    "Graph relationships are saved observations or explicit derivations, not proof of common ownership or a phishing campaign.",
    "Shared public IPs can belong to a CDN or shared hosting. A shared crt.sh record identifies the same CT entry, not a verified live TLS deployment.",
    "A certificate name match is based on names recorded in CT. No live certificate handshake or hostname validation was performed.",
    "Certificate names and records are bounded samples. Older investigations may contain only certificate summaries.",
    "Correlation rules explain existing evidence and add no risk points; threat sources may overlap.",
]


def provenance(source, path, envelope=None, *, observed_at=None, value=None):
    return {"source": source, "path": path,
            "observed_at": (envelope or {}).get("collected_at", observed_at), "value": value}


def facts(job):
    evidence = job.get("result") or {}
    sources = evidence.get("collectors", job.get("progress", {}).get("collectors", {}))
    hostname = urlsplit(job["url"]).hostname
    hostname = canonical_dns_name(hostname) or hostname
    literal = None
    try:
        literal = str(ip_address(hostname))
    except ValueError:
        pass
    dns = sources.get("dns", {})
    dns_data = dns.get("data", {})
    root = None if literal else canonical_dns_name(evidence.get("root_domain") or dns_data.get("root_domain"))
    ips = {}
    if literal and public_ip(literal):
        ips[literal] = provenance("Submitted URL", "url", observed_at=job.get("created_at"), value=job["url"])
    dns_hostname = canonical_dns_name(dns_data.get("domain"))
    if not literal and dns.get("status") in {"completed", "partial"} and (dns_hostname is None or dns_hostname == hostname):
        for kind in ("A", "AAAA"):
            for index, value in enumerate(dns_data.get(kind) or []):
                try:
                    address = str(ip_address(value))
                except ValueError:
                    continue
                if ip_address(address).version == (4 if kind == "A" else 6) and public_ip(address):
                    ips[address] = provenance("Cloudflare DNS", f"collectors.dns.data.{kind}[{index}]", dns, value=value)
    certificates = []
    crt = sources.get("crtsh", {})
    if crt.get("status") in {"completed", "partial"}:
        query_domain = canonical_dns_name(crt.get("data", {}).get("query_domain"))
        for index, entry in enumerate(crt.get("data", {}).get("certificates", [])):
            identifier = entry.get("id")
            if isinstance(identifier, bool) or not str(identifier).isdigit() or int(identifier) <= 0:
                continue
            names = sorted({name for value in entry.get("dns_names", [])
                            if (name := canonical_dns_name(value, allow_wildcard=True))})
            relevant = bool(root and query_domain == root and any(
                name.removeprefix("*.") == root or name.removeprefix("*.").endswith("." + root) for name in names))
            certificates.append({"id": str(int(identifier)), "names": names, "relevant": relevant,
                                 "query_matches": bool(root and query_domain == root),
                                 "entry": entry, "reference": provenance("crt.sh", f"collectors.crtsh.data.certificates[{index}]", crt, value=str(identifier))})
    return {"evidence": evidence, "sources": sources, "hostname": hostname, "root": root,
            "literal": literal, "ips": ips, "certificates": certificates}


def linked_findings(current):
    sources = current["sources"]
    vt, gsb, whois = (sources.get(name, {}) for name in ("virustotal", "google_safe_browsing", "whois"))
    vt_count = vt.get("data", {}).get("malicious", 0) if vt.get("status") == "completed" else 0
    gsb_flag = gsb.get("status") == "completed" and gsb.get("data", {}).get("flagged") is True
    warning_refs = []
    if isinstance(vt_count, int) and not isinstance(vt_count, bool) and vt_count > 0:
        warning_refs.append(provenance("VirusTotal", "collectors.virustotal.data.malicious", vt, value=vt_count))
    if gsb_flag:
        warning_refs.append(provenance("Google Safe Browsing", "collectors.google_safe_browsing.data.flagged", gsb, value=True))
    findings = []

    def add(rule, title, explanation, references):
        findings.append({"rule": rule, "title": title, "explanation": explanation,
                         "evidence": references, "additional_risk_points": 0})

    if len(warning_refs) == 2:
        add("url_source_agreement", "Two URL sources report warning signals",
            "VirusTotal malicious detections and a Safe Browsing match refer to the submitted URL. Provider coverage may overlap; this does not establish independent confirmation.", warning_refs)
    if warning_refs:
        abuse = sources.get("abuseipdb", {}).get("data", {})
        for address in sorted(current["ips"]):
            check = abuse.get("checks", {}).get(address, {})
            data = check.get("data", {})
            score = data.get("abuse_score")
            try:
                same_ip = str(ip_address(data.get("ip", ""))) == address
            except ValueError:
                same_ip = False
            if check.get("status") == "completed" and same_ip and isinstance(score, int) and not isinstance(score, bool) and 20 <= score <= 100:
                add("url_and_associated_ip", "URL warning linked to an associated IP warning",
                    f"The target is associated with {address}, whose saved abuse reputation is {score}%. Shared hosting can explain IP reputation; this is context rather than campaign attribution.",
                    [*warning_refs, current["ips"][address], provenance("AbuseIPDB", f"collectors.abuseipdb.data.checks[{address}].data.abuse_score", check, value=score)])
        age = whois.get("data", {}).get("domain_age_days")
        recorded_domain = whois.get("data", {}).get("domain")
        registration_matches = recorded_domain is None or canonical_dns_name(recorded_domain) == current["root"]
        if current["root"] and registration_matches and whois.get("status") == "completed" and isinstance(age, int) and not isinstance(age, bool) and 0 <= age < 90:
            add("url_and_recent_registration", "URL warning on a recently registered domain",
                f"The saved URL warning coincides with a registration age of {age} days for the target's registered domain. Age is context and does not establish maliciousness.",
                [*warning_refs, provenance("WHOIS/RDAP", "collectors.whois.data.domain_age_days", whois, value=age)])
    return findings


def build_correlation(job):
    current = facts(job)
    nodes, edges = {}, {}

    def node(kind, value, reference, **attributes):
        identifier = kind + "-" + hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:20]
        if identifier not in nodes:
            nodes[identifier] = {"id": identifier, "type": kind, "value": str(value), "evidence": [], **attributes}
        if reference not in nodes[identifier]["evidence"]:
            nodes[identifier]["evidence"].append(reference)
        return identifier

    def edge(source, target, relation, label, reference, explanation, basis="observed"):
        identity = (source, target, relation)
        if identity not in edges:
            edges[identity] = {"source": source, "target": target, "relation": relation,
                               "label": label, "basis": basis, "explanation": explanation, "evidence": []}
        if reference not in edges[identity]["evidence"]:
            edges[identity]["evidence"].append(reference)

    target_ref = provenance("Submitted URL", "url", observed_at=job.get("created_at"), value=job["url"])
    target = node("url", job["url"], target_ref)
    host = node("ip" if current["literal"] else "hostname", current["hostname"], target_ref)
    edge(target, host, "url_host", "URL hostname", target_ref, "Parsed from the submitted URL; no network inference is required.", "derived")
    domain = None
    if current["root"]:
        reference = provenance("Saved target normalization", "root_domain", observed_at=job.get("created_at"), value=current["root"])
        domain = node("domain", current["root"], reference)
        edge(host, domain, "registered_domain", "Registered domain", reference, "Registered-domain value saved with the investigation.", "derived")
    for address, reference in current["ips"].items():
        ip_node = node("ip", address, reference)
        if not current["literal"]:
            edge(host, ip_node, "dns_resolves_to", "DNS answer", reference, "This resolver returned the public IP for the target hostname at the recorded time. This does not establish ownership.")
        check = current["sources"].get("abuseipdb", {}).get("data", {}).get("checks", {}).get(address)
        if check:
            nodes[ip_node]["reputation"] = {"status": check.get("status"), "data": check.get("data"), "collected_at": check.get("collected_at")}
    manual_address = job.get("request", {}).get("ip")
    if manual_address:
        try:
            manual_address = str(ip_address(manual_address))
        except ValueError:
            manual_address = None
        if manual_address:
            reference = provenance("User input", "request.ip", observed_at=job.get("created_at"), value=manual_address)
            manual = node("ip", manual_address, reference, manual_input=True)
            edge(target, manual, "manual_input", "Additional IP input", reference,
                 "Manually supplied context. Only a separate saved DNS answer or URL IP literal can establish target association.", "context")
    for record in current["certificates"]:
        reference = record["reference"]
        certificate = node("ct_entry", record["id"], reference, certificate=record["entry"])
        if domain and record["query_matches"]:
            edge(domain, certificate, "ct_query_record", "CT query record", reference,
                 "The registered-domain crt.sh query returned this entry. It does not prove that the target currently serves the certificate.", "context")
        for name in record["names"]:
            name_node = node("certificate_name", name, reference)
            edge(certificate, name_node, "ct_lists_name", "Name in CT entry", reference, "This DNS name was recorded in the saved crt.sh entry.")
            if record["relevant"] and certificate_name_matches(name, current["hostname"]):
                edge(host, certificate, "ct_name_match", "CT name match", reference,
                     "A recorded name matches the hostname (a wildcard matches one label). This is a name comparison, not live TLS validation.", "derived")
    all_nodes, all_edges = list(nodes.values()), list(edges.values())
    visible_nodes = all_nodes[:MAX_GRAPH_NODES]
    visible_ids = {entry["id"] for entry in visible_nodes}
    visible_edges = [entry for entry in all_edges if entry["source"] in visible_ids and entry["target"] in visible_ids][:MAX_GRAPH_EDGES]
    crt = current["sources"].get("crtsh", {})
    certificate_data = crt.get("data", {})
    return {"version": CORRELATION_VERSION, "investigation_id": job["id"],
            "snapshot_updated_at": job.get("updated_at"), "nodes": visible_nodes, "edges": visible_edges,
            "findings": linked_findings(current), "limitations": list(LIMITATIONS),
            "certificate_coverage": {"source_status": crt.get("status", "not_collected"),
                                     "records_retained": len(current["certificates"]),
                                     "records_reported": certificate_data.get("certificates_found"),
                                     "records_truncated": certificate_data.get("details_truncated", False),
                                     "name_samples_truncated": sum(record["entry"].get("names_truncated", False) for record in current["certificates"]),
                                     "legacy_summary_only": crt.get("status") == "completed" and "certificates" not in certificate_data},
            "truncation": {"node_limit": MAX_GRAPH_NODES, "edge_limit": MAX_GRAPH_EDGES,
                           "omitted_nodes": len(all_nodes) - len(visible_nodes), "omitted_edges": len(all_edges) - len(visible_edges)}}


def related_investigations(job, history):
    """Compare exact saved observations; never join on an issuer or manual-only IP."""
    current = facts(job)
    current_certificates = {entry["id"]: entry for entry in current["certificates"] if entry["relevant"]}
    matches = []
    for candidate in history:
        if candidate["id"] == job["id"] or candidate["state"] != "completed":
            continue
        other = facts(candidate)
        shared = []
        for address in sorted(set(current["ips"]) & set(other["ips"])):
            shared.append({"type": "public_ip", "value": address,
                           "current_evidence": current["ips"][address], "related_evidence": other["ips"][address]})
        for entry in other["certificates"]:
            if entry["relevant"] and entry["id"] in current_certificates:
                shared.append({"type": "crtsh_entry", "value": entry["id"],
                               "current_evidence": current_certificates[entry["id"]]["reference"], "related_evidence": entry["reference"]})
        if shared:
            matches.append({"id": candidate["id"], "url": candidate["url"], "created_at": candidate["created_at"],
                            "snapshot_updated_at": candidate.get("updated_at"), "shared_observations": shared,
                            "explanation": "Exact public IP or crt.sh entry observed in both saved investigations. This is a review lead, not a campaign verdict."})
    return matches
