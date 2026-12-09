"""Single-URL investigations with explicit source states and IP associations."""
from ipaddress import ip_address
import asyncio
from contextlib import asynccontextmanager
import os
import sqlite3
from typing import Literal
from uuid import UUID

from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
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
from config import BASE_DIR, INVESTIGATION_WORKERS, MAX_ASSOCIATED_IPS, MAX_PENDING_INVESTIGATIONS, database_path
from correlation import HISTORY_COMPARISON_LIMIT, build_correlation, related_investigations
from jobs import InvestigationWorkers
from reports import build_report, render_html, render_json
from scorer import calculate_risk_score
from storage import IdempotencyConflict, InvestigationStore, QueueFull
from targets import normalize_url, public_ip, target_details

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


def root():
    return FileResponse(BASE_DIR / "static" / "index.html")


def configuration():
    return {"urlscan_visibility": os.getenv("URLSCAN_VISIBILITY", "private"),
            "max_associated_ips": MAX_ASSOCIATED_IPS,
            "background_workers": INVESTIGATION_WORKERS,
            "max_pending_investigations": MAX_PENDING_INVESTIGATIONS}


def investigate(request: InvestigateRequest, on_progress=None, urlscan_visibility=None):
    """Shared engine for background jobs and the legacy synchronous endpoint."""
    hostname, root_domain, literal = target_details(request.url)
    collectors = {}
    manual_done = False

    def publish(stage):
        if on_progress:
            on_progress({"stage": stage, "completed_steps": len(collectors) + int(manual_done),
                         "total_steps": 9 if request.ip is not None else 8,
                         "collectors": collectors})

    def collect(key, source, function, *args, **kwargs):
        publish(key)
        collectors[key] = run(source, function, *args, **kwargs)
        publish(key)
        return collectors[key]

    publish("dns")
    dns = collect("dns", "Cloudflare DNS", dns_lookup, hostname, root_domain) if not literal else unavailable(
        "Cloudflare DNS", "not_applicable", "The target is an IP literal; hostname DNS checks do not apply.", status="skipped")
    collectors["dns"] = dns
    publish("abuseipdb")
    abuse = associated_ip_checks(dns, literal)
    collectors["abuseipdb"] = abuse
    publish("abuseipdb")
    # Known non-public or unresolved targets must not trigger fresh third-party scans.
    can_submit = bool(abuse["data"]["resolved_ips"]) and not abuse["data"]["excluded_ips"] and abuse["data"]["resolution_complete"]
    submit = request.submit_scans and can_submit
    collect("virustotal", "VirusTotal", vt_scan, request.url, submit=submit)
    collect("google_safe_browsing", "Google Safe Browsing", gsb_check, request.url)
    for key, source, function in (("whois", "WHOIS/RDAP", whois_lookup), ("crtsh", "crt.sh", check_domain)):
        if root_domain:
            collect(key, source, function, root_domain)
        else:
            collectors[key] = unavailable(source, "not_applicable", "Domain-only lookup does not apply to an IP literal.", status="skipped")
            publish(key)
    scan_options = {"submit": submit}
    if urlscan_visibility is not None:
        scan_options["visibility"] = urlscan_visibility
    collect("urlscan", "URLScan", urlscan_scan, request.url, **scan_options)
    manual = None
    if request.ip is not None:
        publish("manual_ip")
        address = str(request.ip)
        associated = address in abuse["data"]["resolved_ips"]
        manual = {"ip": address, "associated_with_target": associated, "used_in_score": address in abuse["data"]["checks"],
                  "result": abuse["data"]["checks"].get(address) or run("AbuseIPDB", check_ip, address)}
        manual_done = True
    publish("assessment")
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


def background_runner(payload, progress):
    request = InvestigateRequest(**{key: value for key, value in payload.items() if not key.startswith("_")})
    return investigate(request, on_progress=progress, urlscan_visibility=payload["_urlscan_visibility"])


def create_app(*, db_path=None, runner=None, worker_count=INVESTIGATION_WORKERS,
               max_pending=MAX_PENDING_INVESTIGATIONS):
    store = InvestigationStore(db_path if db_path is not None else database_path())
    workers = InvestigationWorkers(store, runner or background_runner, worker_count=worker_count)

    @asynccontextmanager
    async def lifespan(application):
        workers.start()
        try:
            yield
        finally:
            await asyncio.to_thread(workers.stop)

    application = FastAPI(title="Phishing OSINT Investigator", version="0.5.0", lifespan=lifespan)
    application.state.store = store
    application.state.workers = workers
    application.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
    application.add_api_route("/", root, methods=["GET"])
    application.add_api_route("/configuration", configuration, methods=["GET"])

    @application.middleware("http")
    async def private_saved_results(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/investigations"):
            response.headers["Cache-Control"] = "no-store"
        return response

    # Compatibility for existing clients. Dashboard uses the saved job endpoints.
    @application.post("/investigate", deprecated=True)
    def synchronous_investigation(request: InvestigateRequest):
        return investigate(request)

    @application.post("/investigations", status_code=202)
    def create_investigation(request: InvestigateRequest, response: Response,
                             idempotency_key: UUID | None = Header(default=None)):
        visibility = os.getenv("URLSCAN_VISIBILITY", "private")
        if visibility not in {"private", "unlisted", "public"}:
            raise HTTPException(503, "URLScan visibility configuration is invalid.")
        payload = {**request.model_dump(mode="json"), "_urlscan_visibility": visibility}
        try:
            job = store.create(payload, max_pending=max_pending,
                               request_key=str(idempotency_key) if idempotency_key else None)
        except QueueFull:
            raise HTTPException(429, "Investigation queue is full. Try again after a job finishes.", headers={"Retry-After": "5"}) from None
        except IdempotencyConflict:
            raise HTTPException(409, "This idempotency key was already used with a different investigation request.") from None
        except sqlite3.Error:
            raise HTTPException(503, "Investigation storage is unavailable. Try again later.") from None
        response.headers["Location"] = f"/investigations/{job['id']}"
        return job

    @application.get("/investigations")
    def list_investigations(limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0),
                            state: Literal["queued", "running", "completed", "failed", "interrupted"] | None = None):
        try:
            return store.list(limit=limit, offset=offset, state=state)
        except sqlite3.Error:
            raise HTTPException(503, "Investigation history is temporarily unavailable.") from None

    @application.get("/investigations/{investigation_id}")
    def get_investigation(investigation_id: UUID):
        try:
            job = store.get(str(investigation_id))
        except sqlite3.Error:
            raise HTTPException(503, "Investigation storage is temporarily unavailable.") from None
        if job is None:
            raise HTTPException(404, "Investigation not found.")
        return job

    @application.get("/investigations/{investigation_id}/correlation")
    def get_correlation(investigation_id: UUID, include_related: bool = True):
        job = get_investigation(investigation_id)
        graph = build_correlation(job)
        if include_related:
            try:
                history = store.comparison_history(str(investigation_id), limit=HISTORY_COMPARISON_LIMIT)
            except sqlite3.Error:
                raise HTTPException(503, "Saved comparison history is temporarily unavailable.") from None
            graph["related_investigations"] = related_investigations(job, history["items"])
            graph["history_scope"] = {"compared": len(history["items"]), "available": history["total"],
                                      "limit": HISTORY_COMPARISON_LIMIT, "truncated": history["total"] > len(history["items"])}
        else:
            graph["related_investigations"] = []
            graph["history_scope"] = None
        return graph

    @application.get("/investigations/{investigation_id}/report")
    def export_report(investigation_id: UUID, format: Literal["html", "json"] = "html",
                      download: bool = True):
        # Reuse the same saved snapshot as the dashboard; never invoke a collector.
        job = get_investigation(investigation_id)
        report = build_report(job)
        headers = {
            "Content-Disposition": f"{'attachment' if download else 'inline'}; filename=\"investigation-{investigation_id}.{format}\"",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        }
        if format == "json":
            return Response(render_json(report), media_type="application/json", headers=headers)
        headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox"
        return Response(render_html(report), media_type="text/html", headers=headers)

    return application


app = create_app()
