"""Synthetic pipeline examples; not a real-world detection benchmark."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from evaluation.core import EvaluationError
from evidence_quality import analysis_freshness
from reports import build_report, render_json
from scorer import calculate_risk_score


FIXTURE_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)


def source(name, data=None, *, status="completed"):
    return {"source": name, "status": status, "collected_at": FIXTURE_TIME.isoformat(), "data": data or {},
            "error": None if status == "completed" else {"code": "synthetic_fixture", "message": "Synthetic unavailable-provider fixture."}}


def demo_job(case_id, *, malicious=0, flagged=False, abuse_score=0, age=365, unavailable_vt=False, interrupted=False):
    url = f"https://example.com/demo/{case_id}"
    sources = {
        "dns": source("Cloudflare DNS", {"domain": "example.com", "root_domain": "example.com", "A": ["8.8.8.8"], "AAAA": [], "MX": [], "NS": [], "TXT": []}),
        "virustotal": source("VirusTotal", {"malicious": malicious, "suspicious": 0, "harmless": 60, "undetected": 5,
            "analysis_date": int(FIXTURE_TIME.timestamp()),
            "freshness": analysis_freshness(int(FIXTURE_TIME.timestamp()), observed_at=FIXTURE_TIME)}),
        "google_safe_browsing": source("Google Safe Browsing", {"flagged": flagged, "threats": [{"threat_type": "SOCIAL_ENGINEERING"}] if flagged else []}),
        "whois": source("WHOIS/RDAP", {"domain": "example.com", "domain_age_days": age}),
        "abuseipdb": source("AbuseIPDB", {"resolved_ips": ["8.8.8.8"], "association": "hostname_dns", "checks": {
            "8.8.8.8": source("AbuseIPDB", {"ip": "8.8.8.8", "abuse_score": abuse_score})}}),
        "crtsh": source("crt.sh", {"certificates_found": 0, "issuers": []}),
        "urlscan": source("URLScan", status="skipped"),
    }
    if unavailable_vt:
        sources["virustotal"] = source("VirusTotal", status="error")
    risk = calculate_risk_score(sources)
    evidence = {"url": url, "domain": "example.com", "root_domain": "example.com", "resolved_ips": ["8.8.8.8"],
                "status": "partial" if unavailable_vt else "complete", "manual_ip": None,
                "collectors": sources, "risk": risk,
                "coverage": {"completed": 5 if unavailable_vt else 6, "applicable": 6, "total": 7}}
    return {"synthetic_fixture": True, "id": str(uuid5(NAMESPACE_URL, "phishing-osint-synthetic/" + case_id)), "url": url,
            "state": "interrupted" if interrupted else "completed", "created_at": FIXTURE_TIME.isoformat(),
            "started_at": FIXTURE_TIME.isoformat(), "updated_at": (FIXTURE_TIME + timedelta(seconds=2)).isoformat(),
            "finished_at": (FIXTURE_TIME + timedelta(seconds=2)).isoformat(),
            "request": {"url": url, "ip": None, "submit_scans": False}, "submission_settings": {"urlscan_visibility": "private"},
            "progress": {"stage": "assessment" if interrupted else "finished", "completed_steps": 7 if interrupted else 8,
                         "total_steps": 8, "collectors": sources}, "result": None if interrupted else evidence,
            "error": {"code": "synthetic_interruption", "message": "Synthetic interrupted-job fixture."} if interrupted else None}


DEMO_SCENARIOS = [
    ("strong-warning", "phishing", {"malicious": 12, "flagged": True}),
    ("safe-browsing-warning", "phishing", {"flagged": True}),
    ("clean-observations", "benign", {}),
    ("benign-context-warning", "benign", {"abuse_score": 55, "age": 10}),
    ("weak-detection", "phishing", {"malicious": 1}),
    ("missing-evidence", "phishing", {"unavailable_vt": True}),
    ("interrupted-job", "benign", {"interrupted": True}),
]


def create_demo(output_dir):
    directory = Path(output_dir).resolve() / "synthetic-inputs"
    if directory.exists():
        raise EvaluationError("Synthetic inputs already exist in this output directory. Choose a new output directory to preserve frozen evidence.")
    directory.mkdir(parents=True)
    reports = directory / "reports"
    reports.mkdir()
    manifest = {"schema_version": "1.0", "dataset_id": "synthetic-pipeline-demo", "kind": "synthetic", "split": "validation",
                "description": "Seven invented scenarios exercise scoring, false positives, false negatives, and abstentions. These are not measurements of real-world detection accuracy or speed.", "cases": []}
    for case_id, label, settings in DEMO_SCENARIOS:
        snapshot = demo_job(case_id, **deepcopy(settings))
        relative = f"reports/{case_id}.json"
        (directory / relative).write_text(render_json(build_report(snapshot)), encoding="utf-8")
        manifest["cases"].append({"id": case_id, "report": relative, "label": label,
                                  "label_source": "Invented synthetic scenario defined in evaluation/demo.py; no external target was investigated.",
                                  "labeled_at": FIXTURE_TIME.isoformat()})
    path = directory / "manifest.json"
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return path
