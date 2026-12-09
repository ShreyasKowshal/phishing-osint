"""Audit one fixed, lookup-only target with python -m diagnostics."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time
from unittest.mock import patch
from urllib.parse import urlsplit

import requests
from fastapi.testclient import TestClient

from config import api_key
from main import create_app
from reports import snapshot_digest


TARGET = "https://example.com/"
KEY_NAMES = ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY",
             "GOOGLE_SAFE_BROWSING_API_KEY", "URLSCAN_API_KEY")
LOOKUP_HOSTS = {"cloudflare-dns.com", "api.abuseipdb.com", "www.virustotal.com",
                "safebrowsing.googleapis.com", "rdap.org", "crt.sh"}


def traced_request(request, trace):
    """Record only safe metadata and block fresh scan requests before sending."""
    def send(method, url, **kwargs):
        host = urlsplit(url).hostname
        method = method.upper()
        allowed = (urlsplit(url).scheme == "https" and host in LOOKUP_HOSTS and
                   (method == "GET" or
                    (method == "POST" and host == "safebrowsing.googleapis.com")))
        entry = {"method": method, "host": host if host in LOOKUP_HOSTS else "other"}
        trace.append(entry)
        if not allowed:
            entry["blocked"] = True
            raise requests.RequestException("Request is outside the lookup-only audit.")
        started = time.perf_counter()
        try:
            response = request(method, url, **kwargs)
            entry["http_status"] = response.status_code
            return response
        except requests.RequestException as error:
            entry["failure"] = ("timeout" if isinstance(error, requests.Timeout)
                                else "connection_error")
            raise
        finally:
            entry["elapsed_seconds"] = round(time.perf_counter() - started, 3)
    return send


def audit(output_dir):
    # A dedicated directory prevents mixing audit data with real analyst history.
    output_dir.mkdir(parents=True, exist_ok=False)
    database = output_dir / "investigations.sqlite3"
    trace = []
    started = datetime.now(timezone.utc).isoformat()
    checks = {}
    with patch("requests.request", traced_request(requests.request, trace)):
        with TestClient(create_app(db_path=database, worker_count=1)) as client:
            receipt = client.post("/investigations", json={"url": TARGET, "submit_scans": False})
            if receipt.status_code != 202:
                raise RuntimeError("Could not queue the audit investigation.")
            identifier = receipt.json()["id"]
            deadline = time.monotonic() + 120
            while True:
                response = client.get(f"/investigations/{identifier}")
                if response.status_code != 200:
                    raise RuntimeError("Could not read the saved audit investigation.")
                saved = response.json()
                if saved["state"] not in {"queued", "running"}:
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError("Audit polling deadline reached; inspect the isolated database.")
                time.sleep(0.25)
            before_exports = len(trace)
            json_export = client.get(f"/investigations/{identifier}/report?format=json")
            html_export = client.get(f"/investigations/{identifier}/report?format=html")
            if json_export.status_code != 200 or html_export.status_code != 200:
                raise RuntimeError("Could not export the saved audit investigation.")
            report = json_export.json()
            digest = snapshot_digest(saved)
            checks.update(
                job_completed=saved["state"] == "completed",
                export_matches_saved_snapshot=report["investigation"] == saved,
                json_fingerprint_matches=report["snapshot_sha256"] == digest,
                html_contains_fingerprint=digest in html_export.text,
                exports_made_no_provider_requests=len(trace) == before_exports,
            )
            (output_dir / "investigation.json").write_text(json_export.text, encoding="utf-8")
            (output_dir / "investigation.html").write_text(html_export.text, encoding="utf-8")
        before_restart = len(trace)
        with TestClient(create_app(db_path=database, worker_count=1)) as client:
            restored = client.get(f"/investigations/{identifier}")
            checks["restart_preserves_snapshot"] = restored.status_code == 200 and restored.json() == saved
        checks["restart_made_no_provider_requests"] = len(trace) == before_restart
    evidence = saved.get("result") or {}
    sources = {name: {"status": source["status"], "error": source["error"]}
               for name, source in evidence.get("collectors", {}).items()}
    checks["no_disallowed_requests"] = not any(entry.get("blocked") for entry in trace)
    checks["fresh_scan_not_requested_or_enabled"] = (
        saved["request"]["submit_scans"] is False and
        evidence.get("submission", {}).get("enabled") is False)
    checks["urlscan_skipped"] = sources.get("urlscan", {}).get("status") == "skipped"
    expected = {"dns", "abuseipdb", "virustotal", "google_safe_browsing", "whois", "crtsh"}
    checks["all_applicable_sources_completed"] = all(
        sources.get(name, {}).get("status") == "completed" for name in expected)
    summary = {
        "schema_version": "1.0", "started_at": started,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "target": TARGET, "mode": "lookup_only", "job_id": identifier,
        "configured_keys": {name: bool(api_key(name)) for name in KEY_NAMES},
        "job_state": saved["state"], "evidence_status": evidence.get("status"),
        "source_coverage": evidence.get("coverage"), "sources": sources,
        "checks": checks, "passed": all(checks.values()), "requests": trace,
        "limitations": [
            "One target at one time; not a detection-accuracy or availability benchmark.",
            "URLScan fresh submissions and VirusTotal fresh scans were not tested.",
            "A successful request now cannot diagnose an earlier provider failure.",
            "Lookup requests share the target with providers and can consume API quota.",
            "Local exports contain saved provider evidence; review before sharing.",
        ],
    }
    (output_dir / "audit-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m diagnostics",
        description="Opt-in live lookup audit of example.com. Uses configured API keys/quota; never submits fresh scans.")
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="New isolated directory for the audit database, reports, and safe metadata summary.")
    args = parser.parse_args(argv)
    try:
        summary = audit(args.output_dir)
    except FileExistsError:
        print("Audit directory already exists; choose a new directory.", file=sys.stderr)
        return 2
    except Exception:
        # Do not leak authenticated request URLs, credentials, or response bodies.
        print("Audit could not finish. Inspect local artifacts, configuration, and filesystem access.", file=sys.stderr)
        return 2
    print("Live lookup audit: " + ("PASS" if summary["passed"] else "PARTIAL OR FAILED"))
    for source, value in summary["sources"].items():
        code = (value["error"] or {}).get("code")
        print(f"{source}: {value['status']}" + (f" ({code})" if code else ""))
    print(args.output_dir / "audit-summary.json")
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
