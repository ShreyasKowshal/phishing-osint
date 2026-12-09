"""Single-URL investigations with explicit source states and IP associations."""
from ipaddress import ip_address
import os

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, IPvAnyAddress, field_validator

from collectors.abuseipdb import check_ip
from collectors.common import collector, result, unavailable
from collectors.crtsh import check_domain
from collectors.dns_lookup import lookup as dns_lookup
from collectors.safebrowsing import check_url as gsb_check
from collectors.urlscan import scan_url as urlscan_scan
from collectors.virustotal import scan_url as vt_scan
from collectors.whois_lookup import lookup as whois_lookup
from config import BASE_DIR, MAX_ASSOCIATED_IPS
from scorer import calculate_risk_score
from targets import normalize_url, public_ip, target_details

app = FastAPI(title="Phishing OSINT Investigator", version="0.2.0")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")


class InvestigateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str
    ip: IPvAnyAddress | None = None
    submit_scans: bool = False

    @field_validator("url", mode="before")
    @classmethod
    def validate_url(cls, value):
        return normalize_url(value)

    @field_validator("ip", mode="before")
    @classmethod
    def empty_ip(cls, value):
        return None if value == "" else value

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, value):
        if value is not None and not public_ip(str(value)):
            raise ValueError("Only public IP reputation lookups are supported.")
        return value


def run(source, function, *args, **kwargs):
    # A final isolation boundary also protects against future collector regressions.
    return collector(source)(function)(*args, **kwargs)


def associated_ip_checks(dns, literal_ip=None):
    data = dns["data"]
    addresses = [literal_ip] if literal_ip else (data.get("A") or []) + (data.get("AAAA") or [])
    resolved, excluded = set(), set()
    for address in addresses:
        normalized = str(ip_address(address))
        (resolved if public_ip(normalized) else excluded).add(normalized)
    resolved = sorted(resolved, key=lambda address: (ip_address(address).version, int(ip_address(address))))
    checked, omitted = resolved[:MAX_ASSOCIATED_IPS], resolved[MAX_ASSOCIATED_IPS:]
    complete_resolution = bool(literal_ip) or (
        data.get("A") is not None and data.get("AAAA") is not None
    )
    checks = {address: run("AbuseIPDB", check_ip, address) for address in checked}
    payload = {"resolved_ips": resolved, "checked_ips": checked, "omitted_ips": omitted,
               "excluded_ips": sorted(excluded), "resolution_complete": complete_resolution,
               "association": "url_ip_literal" if literal_ip else "hostname_dns", "checks": checks}
    if not checks:
        return unavailable("AbuseIPDB", "no_associated_public_ip", "No associated public IP was available to investigate.",
                           status="skipped", data=payload)
    complete_checks = sum(check["status"] == "completed" for check in checks.values())
    complete = complete_checks == len(checks) and complete_resolution and not omitted and not excluded
    status = "completed" if complete else "partial" if complete_checks else "error"
    error = None if complete else {"code": "incomplete_ip_coverage", "message": "Some IP evidence is missing; inspect the individual checks and resolution details."}
    return result("AbuseIPDB", status, payload, error)


@app.get("/")
def root():
    return FileResponse(BASE_DIR / "static" / "index.html")


@app.get("/configuration")
def configuration():
    return {"urlscan_visibility": os.getenv("URLSCAN_VISIBILITY", "private"),
            "max_associated_ips": MAX_ASSOCIATED_IPS}


@app.post("/investigate")
def investigate(request: InvestigateRequest):
    hostname, root_domain, literal = target_details(request.url)
    dns = run("Cloudflare DNS", dns_lookup, hostname, root_domain) if not literal else unavailable(
        "Cloudflare DNS", "not_applicable", "The target is an IP literal; hostname DNS checks do not apply.", status="skipped")
    abuse = associated_ip_checks(dns, literal)
    # Known non-public or unresolved targets must not trigger fresh third-party scans.
    can_submit = bool(abuse["data"]["resolved_ips"]) and not abuse["data"]["excluded_ips"] and abuse["data"]["resolution_complete"]
    submit = request.submit_scans and can_submit
    collectors = {
        "virustotal": run("VirusTotal", vt_scan, request.url, submit=submit),
        "abuseipdb": abuse,
        "google_safe_browsing": run("Google Safe Browsing", gsb_check, request.url),
        "whois": run("WHOIS/RDAP", whois_lookup, root_domain) if root_domain else unavailable(
            "WHOIS/RDAP", "not_applicable", "Domain registration does not apply to an IP literal.", status="skipped"),
        "dns": dns,
        "crtsh": run("crt.sh", check_domain, root_domain) if root_domain else unavailable(
            "crt.sh", "not_applicable", "Domain certificate lookup does not apply to an IP literal.", status="skipped"),
        "urlscan": run("URLScan", urlscan_scan, request.url, submit=submit),
    }
    manual = None
    if request.ip is not None:
        address = str(request.ip)
        associated = address in abuse["data"]["resolved_ips"]
        manual = {"ip": address, "associated_with_target": associated, "used_in_score": address in abuse["data"]["checks"],
                  "result": abuse["data"]["checks"].get(address) or run("AbuseIPDB", check_ip, address)}
    risk = calculate_risk_score(collectors)
    applicable = [value for value in collectors.values() if not (
        value["status"] == "skipped" and value["error"]["code"] in {"not_applicable", "submission_disabled"})]
    completed = sum(value["status"] == "completed" for value in applicable)
    return {"url": request.url, "domain": hostname, "root_domain": root_domain,
            "resolved_ips": abuse["data"]["resolved_ips"], "manual_ip": manual,
            "submission": {"requested": request.submit_scans, "enabled": submit,
                           "note": "Fresh scans require complete public IP resolution; lookups still share the URL with providers."},
            "status": "complete" if completed == len(applicable) else "partial",
            "coverage": {"completed": completed, "applicable": len(applicable), "total": len(collectors)},
            "risk": risk, "collectors": collectors}
