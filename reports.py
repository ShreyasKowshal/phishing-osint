"""Offline reports built only from a saved investigation, never from live lookups."""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
from html import escape
import json
from urllib.parse import urlsplit

from correlation import build_correlation


REPORT_SCHEMA_VERSION = "1.1"
SOURCE_NAMES = {
    "dns": "Cloudflare DNS", "abuseipdb": "AbuseIPDB", "virustotal": "VirusTotal",
    "google_safe_browsing": "Google Safe Browsing", "whois": "WHOIS / RDAP",
    "crtsh": "crt.sh", "urlscan": "URLScan",
}
LIMITATIONS = [
    "The risk score is an uncalibrated rule-based assessment, not a probability or a guarantee of safety.",
    "Indicators in this report are observed investigation subjects and context; their presence does not establish maliciousness.",
    "Provider findings and DNS associations are point-in-time observations. This export does not refresh them.",
    "Missing, failed, and pending checks can hide additional risk. Job completion does not mean every source succeeded.",
    "Shared hosting can affect IP reputation; a DNS association does not establish ownership or campaign membership.",
    "Certificate log IDs and recorded names are historical context, not certificate fingerprints or live TLS validation; older records may contain only summaries.",
    "The snapshot fingerprint detects changes relative to a known digest; it is not a digital signature or independent verification of provider findings.",
]


def snapshot_digest(snapshot):
    canonical = json.dumps(snapshot, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def indicator_inventory(job, evidence, collectors):
    """Keep manually supplied IPs distinct from actual hostname associations."""
    entries = []
    seen = set()

    def add(kind, value, relationship, source, observed_at):
        if value is None or value == "":
            return
        identity = (kind, str(value), relationship)
        if identity not in seen:
            seen.add(identity)
            entries.append({"type": kind, "value": str(value), "relationship": relationship,
                            "source": source, "observed_at": observed_at, "classification": "observed"})

    target = job["url"]
    created = job["created_at"]
    dns = collectors.get("dns", {})
    dns_data = dns.get("data", {})
    abuse = collectors.get("abuseipdb", {})
    abuse_data = abuse.get("data", {})
    hostname = evidence.get("domain") or dns_data.get("domain") or urlsplit(target).hostname
    registered_domain = evidence.get("root_domain") or dns_data.get("root_domain")
    add("URL", target, "Submitted investigation target", "User input", created)
    add("Hostname", hostname, "Hostname of submitted URL", "Submitted URL", created)
    add("Registered domain", registered_domain, "Registered domain of target hostname", "Saved target normalization", created)
    associated = evidence.get("resolved_ips", abuse_data.get("resolved_ips", []))
    association = "IP literal in submitted URL" if abuse_data.get("association") == "url_ip_literal" else "DNS-associated public IP"
    for address in associated:
        add("IP address", address, association, "Submitted URL" if association.startswith("IP literal") else "Cloudflare DNS",
            created if association.startswith("IP literal") else dns.get("collected_at"))
    # Interrupted jobs may have saved DNS evidence before the IP checking stage.
    if not associated:
        for kind in ("A", "AAAA"):
            for address in dns_data.get(kind) or []:
                add("IP address", address, "Observed DNS answer; reputation association may be incomplete",
                    "Cloudflare DNS", dns.get("collected_at"))
    for kind in ("MX", "NS", "TXT"):
        for value in dns_data.get(kind) or []:
            add(f"DNS {kind}", value, "Registered-domain DNS context", "Cloudflare DNS", dns.get("collected_at"))
    for address in abuse_data.get("excluded_ips", []):
        add("IP address", address, "Non-public DNS answer; excluded from reputation checks", "Cloudflare DNS", dns.get("collected_at"))
    manual = evidence.get("manual_ip")
    manual_address = (manual or {}).get("ip") or job.get("request", {}).get("ip")
    if manual_address:
        relationship = "Manually supplied IP; association not established in this snapshot"
        if manual:
            relationship = "Manually supplied IP; associated with target" if manual.get("associated_with_target") else "Manually supplied IP; not associated with target and excluded from score"
        add("IP address", manual_address, relationship, "User input", created)
    return entries


def build_report(job):
    snapshot = deepcopy(job)
    evidence = snapshot.get("result") or {}
    final = snapshot["state"] == "completed" and bool(evidence)
    collectors = evidence.get("collectors", snapshot.get("progress", {}).get("collectors", {}))
    risk = evidence.get("risk") if final else None
    if final:
        summary = f"The saved assessment is {risk['label']} with a rule-based score of {risk['score']}/100."
        if evidence.get("status") != "complete" or risk.get("assessment_status") == "partial":
            summary += " Evidence is incomplete; review source availability and scoring coverage before drawing conclusions."
        elif risk["label"] == "LOW":
            summary += " A low score does not establish that the target is safe."
    else:
        summary = f"This is an interim snapshot of a {snapshot['state']} investigation. No final risk assessment is available."
    if snapshot.get("synthetic_fixture") is True or evidence.get("synthetic_fixture") is True:
        summary = "SYNTHETIC FIXTURE: this is invented pipeline test data, not a real investigation. " + summary
    gaps = [{"source": SOURCE_NAMES.get(key, key), "status": value.get("status", "unknown"),
             "reason": (value.get("error") or {}).get("message") or "Source did not complete."}
            for key, value in collectors.items() if value.get("status") != "completed"]
    freshness = collectors.get("virustotal", {}).get("data", {}).get("freshness")
    if freshness and freshness.get("status") != "fresh":
        gaps.append({"source": "VirusTotal", "status": freshness.get("status", "unknown"),
                     "reason": freshness.get("note") or "Analysis age is unavailable."})
    for key in SOURCE_NAMES:
        if key not in collectors:
            gaps.append({"source": SOURCE_NAMES[key], "status": "not_collected", "reason": "No saved source evidence is available in this snapshot."})
    follow_up = [
        "Review the source evidence and timestamps before deciding on an incident response action.",
        "Corroborate infrastructure associations and account for shared hosting before attributing a campaign.",
    ]
    if freshness and freshness.get("status") != "fresh":
        follow_up.append("Review the last analysis time separately from collection time. A successful lookup can return historical evidence; request a fresh analysis only as a deliberate, authorized action.")
    if not final:
        follow_up.insert(0, "Reopen the saved investigation to check its state. If it failed or was interrupted, deliberately start a new investigation when appropriate.")
    elif risk["label"] in {"MEDIUM", "HIGH", "CRITICAL"}:
        follow_up.insert(0, "Review the scored findings for triage and apply your organization's incident response procedures.")
    if (risk or {}).get("coverage", {}).get("missing") or gaps:
        follow_up.append("Review unavailable and deliberately skipped checks separately. Retry missing evidence only when justified and within provider quotas.")
    if any(source.get("status") == "pending" for source in collectors.values()):
        follow_up.append("Use the saved analysis or scan ID to inspect the existing provider analysis; exporting does not poll or resubmit it.")
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "report_type": "final" if final else "interim",
        "snapshot_sha256": snapshot_digest(snapshot),
        "executive_summary": summary,
        "indicators": indicator_inventory(snapshot, evidence, collectors),
        "evidence_gaps": gaps,
        "follow_up": follow_up,
        "limitations": list(LIMITATIONS),
        "correlation": build_correlation(snapshot),
        "investigation": snapshot,
    }


def render_json(report):
    return json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def text(value):
    return escape("Not available" if value is None else str(value), quote=True)


def table(headers, rows):
    head = "".join(f"<th scope=\"col\">{text(header)}</th>" for header in headers)
    body = "".join("<tr>" + "".join(f"<td>{text(value)}</td>" for value in row) + "</tr>" for row in rows)
    if not body:
        body = f'<tr><td colspan="{len(headers)}">None recorded in this snapshot.</td></tr>'
    return f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def items(values):
    return "<ul>" + "".join(f"<li>{text(value)}</li>" for value in values) + "</ul>"


def defang(value):
    return str(value).replace("https://", "hxxps://").replace("http://", "hxxp://").replace(".", "[.]")


REPORT_STYLE = """
:root { color-scheme: light; font-family: system-ui, sans-serif; color: #172133; background: #f1f4f8; }
* { box-sizing: border-box; }
body { margin: 0; padding: 32px 20px; }
main { max-width: 1080px; margin: auto; background: #fff; padding: 40px; border: 1px solid #d4dce7; border-radius: 12px; }
h1 { margin: 8px 0 16px; font-size: 2rem; color: #142c52; }
h2 { margin: 32px 0 12px; color: #142c52; font-size: 1.2rem; }
h3 { margin: 20px 0 8px; font-size: 1rem; }
p, li { line-height: 1.6; overflow-wrap: anywhere; }
li { margin-bottom: 8px; }
.eyebrow { color: #52647b; font-weight: 600; font-size: .85rem; letter-spacing: .06em; }
.assessment { background: #edf3fc; border-left: 5px solid #345b91; padding: 16px 20px; margin: 20px 0; }
.notice { color: #52647b; font-size: .9rem; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: .87rem; table-layout: fixed; }
th, td { padding: 10px; border: 1px solid #d4dce7; text-align: left; vertical-align: top; overflow-wrap: anywhere; white-space: pre-wrap; }
th { background: #edf1f7; }
pre { padding: 16px; background: #f4f6fa; border: 1px solid #d4dce7; white-space: pre-wrap; overflow-wrap: anywhere; font-size: .8rem; line-height: 1.5; }
code { overflow-wrap: anywhere; }
footer { margin-top: 32px; padding-top: 16px; border-top: 1px solid #d4dce7; }
@media (max-width: 640px) { body { padding: 12px; } main { padding: 20px; } h1 { font-size: 1.6rem; } table { min-width: 620px; } }
@media print { :root { background: #fff; } body, main { margin: 0; padding: 0; border: 0; } h2, h3 { break-after: avoid; } tr { break-inside: avoid; } .table-wrap { overflow: visible; } table { min-width: 0; } pre { font-size: 8pt; } }
"""


def render_html(report):
    job = report["investigation"]
    evidence = job.get("result") or {}
    collectors = evidence.get("collectors", job.get("progress", {}).get("collectors", {}))
    risk = evidence.get("risk") if report["report_type"] == "final" else None
    title = "Phishing investigation report" if report["report_type"] == "final" else "Interim investigation snapshot"
    metadata = [("Investigation ID", job["id"]), ("Target (defanged)", defang(job["url"])),
                ("Job state", job["state"]), ("Created (UTC)", job["created_at"]),
                ("Started (UTC)", job.get("started_at")), ("Finished (UTC)", job.get("finished_at")),
                ("Snapshot last updated (UTC)", job["updated_at"]), ("Exported (UTC)", report["generated_at"]),
                ("Report schema", report["schema_version"])]
    assessment = []
    if risk:
        assessment = [("Risk label", risk["label"]), ("Observed score", f"{risk['score']}/100"),
                      ("Scoring model version", risk.get("model_version", "Unrecorded (legacy snapshot)")),
                      ("Evidence completeness", evidence.get("status")), ("Scoring assessment", risk.get("assessment_status"))]
        for name, coverage in (("Source coverage", evidence.get("coverage")), ("Scoring coverage", risk.get("coverage"))):
            if coverage:
                assessment.append((name, f"{coverage['completed']}/{coverage['applicable']} applicable checks completed"))
        assessment.append(("Missing scoring evidence", ", ".join(risk.get("coverage", {}).get("missing", [])) or "None recorded"))
    else:
        assessment = [("Final risk assessment", "Not available"),
                      ("Processed steps", f"{job['progress']['completed_steps']}/{job['progress']['total_steps']}")]
    contributions = (risk or {}).get("contributions", [])
    contribution_rows = [(SOURCE_NAMES.get(value["source"], value["source"]), value["points"], value["explanation"]) for value in contributions]
    source_rows = [(value.get("source") or SOURCE_NAMES.get(key, key), value.get("status"), value.get("collected_at"),
                    (value.get("error") or {}).get("message") or "No collector error recorded") for key, value in collectors.items()]
    source_sections = []
    for key, source in collectors.items():
        source_sections.append(f"<section><h3>{text(SOURCE_NAMES.get(key, key))}</h3>"
                               f"<pre>{text(json.dumps(source, ensure_ascii=False, indent=2))}</pre></section>")
    manual = evidence.get("manual_ip")
    manual_section = ""
    if manual:
        manual_section = "<h2>Additional manually supplied IP</h2>" + table(
            ["IP (defanged)", "Associated with target", "Used in target score"],
            [(defang(manual["ip"]), manual.get("associated_with_target"), manual.get("used_in_score"))]
        ) + f"<pre>{text(json.dumps(manual.get('result'), ensure_ascii=False, indent=2))}</pre>"
    error_section = ""
    if job.get("error"):
        error_section = f"<p><strong>Job outcome:</strong> {text(job['error']['message'])}</p>"
    gap_rows = [(gap["source"], gap["status"], gap["reason"]) for gap in report["evidence_gaps"]]
    inventory_rows = [(entry["type"], defang(entry["value"]), entry["relationship"], entry["source"], entry["observed_at"]) for entry in report["indicators"]]
    correlation = report["correlation"]
    graph_nodes = {node["id"]: node for node in correlation["nodes"]}
    relationship_rows = [(defang(graph_nodes[edge["source"]]["value"]), edge["label"],
                          defang(graph_nodes[edge["target"]]["value"]), edge["basis"], edge["explanation"],
                          json.dumps(edge["evidence"], ensure_ascii=False)) for edge in correlation["edges"]]
    correlation_findings = "".join(
        f"<h3>{text(finding['title'])}</h3><p>{text(finding['explanation'])}</p><pre>{text(json.dumps(finding['evidence'], ensure_ascii=False, indent=2))}</pre>"
        for finding in correlation["findings"]
    ) or "<p>No correlation rule matched the available evidence. This does not establish safety.</p>"
    return f'''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>{text(title)} — {text(job['id'])}</title><style>{REPORT_STYLE}</style></head>
<body><main>
<header><p class="eyebrow">PHISHING OSINT INVESTIGATOR · {text(report['report_type'].upper())}</p><h1>{text(title)}</h1>
<p class="notice">This document contains investigated URLs and saved threat-intelligence evidence. Handle it according to your organization's information-sharing rules.</p></header>
<section><h2>Executive assessment</h2><div class="assessment"><p>{text(report['executive_summary'])}</p>{error_section}</div>
{table(['Assessment', 'Saved finding'], assessment)}</section>
<section><h2>Investigation record</h2>{table(['Field', 'Value'], metadata)}</section>
<section><h2>Observed indicators and context</h2><p class="notice">Presence in this inventory does not establish maliciousness. Values are defanged for display; JSON exports retain original values. Infrastructure associations are observations, not campaign attribution.</p>
{table(['Type', 'Value (defanged)', 'Relationship', 'Source', 'Observed at (UTC)'], inventory_rows)}</section>
<section><h2>Score breakdown</h2><p class="notice">These are the saved scoring contributions. Exporting does not recalculate the assessment.</p>
{table(['Source', 'Points', 'Explanation'], contribution_rows)}</section>
<section><h2>Correlated evidence</h2><p class="notice">Derived from this saved snapshot using correlation version {text(correlation['version'])}. These contextual rules add no score points. Comparisons with other investigations are available only in the dashboard.</p>{correlation_findings}</section>
<section><h2>Evidence relationships</h2>{table(['From (defanged)', 'Relationship', 'To (defanged)', 'Basis', 'Meaning', 'Provenance'], relationship_rows)}
<p class="notice">Graph limits omitted {text(correlation['truncation']['omitted_nodes'])} nodes and {text(correlation['truncation']['omitted_edges'])} relationships. The source evidence appendix retains the stored evidence.</p>{items(correlation['limitations'])}</section>
<section><h2>Source coverage and provenance</h2>{table(['Source', 'Status', 'Collected at (UTC)', 'Collector note'], source_rows)}</section>
<section><h2>Missing, pending, and skipped evidence</h2>{table(['Source', 'Status', 'Reason'], gap_rows)}</section>
{manual_section}
<section><h2>Recommended analyst follow-up</h2>{items(report['follow_up'])}</section>
<section><h2>Limitations</h2>{items(report['limitations'])}</section>
<section><h2>Saved source evidence</h2><p class="notice">Original structured values are reproduced below as inert text. This report loads no external images, scripts, or fonts.</p>{''.join(source_sections) or '<p>No source evidence was collected in this snapshot.</p>'}</section>
<footer><p><strong>Saved snapshot SHA-256:</strong> <code>{text(report['snapshot_sha256'])}</code></p>
<p class="notice">The fingerprint covers the canonical JSON of the saved investigation, excluding export metadata. It is not a digital signature. Open the downloaded HTML offline or use your browser's Print command for a paper copy.</p></footer>
</main></body></html>'''
