from copy import deepcopy
from html.parser import HTMLParser
import json
from unittest.mock import Mock
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest

from collectors.common import result, unavailable
from main import create_app
from reports import build_report, render_html, render_json, snapshot_digest
from storage import InvestigationStore


def saved_job():
    collectors = {
        "dns": result("Cloudflare DNS", data={"domain": "login.example.co.uk", "root_domain": "example.co.uk",
            "A": ["8.8.8.8"], "AAAA": [], "MX": [], "NS": ["ns.example.co.uk."], "TXT": ['"v=spf1 -all"']}),
        "abuseipdb": result("AbuseIPDB", data={"resolved_ips": ["8.8.8.8"], "association": "hostname_dns", "checks": {}}),
        "virustotal": result("VirusTotal", data={"malicious": 5, "suspicious": 0}),
        "google_safe_browsing": result("Google Safe Browsing", data={"flagged": False, "threats": []}),
        "whois": result("WHOIS/RDAP", data={"domain_age_days": 365}),
        "crtsh": unavailable("crt.sh", "timeout", "Provider request timed out."),
        "urlscan": unavailable("URLScan", "submission_disabled", "Fresh submissions are disabled.", status="skipped"),
    }
    created = "2026-12-09T10:00:00+00:00"
    risk = {"score": 25, "label": "MEDIUM", "assessment_status": "complete", "flags": ["Five engines flagged this URL."],
            "coverage": {"completed": 4, "applicable": 4, "missing": []},
            "contributions": [{"source": "virustotal", "points": 25, "explanation": "Five engines flagged this URL."}]}
    return {"id": str(uuid4()), "url": "https://login.example.co.uk/account", "state": "completed",
            "created_at": created, "updated_at": created, "started_at": created, "finished_at": created,
            "request": {"url": "https://login.example.co.uk/account", "ip": "1.1.1.1", "submit_scans": False},
            "submission_settings": {"urlscan_visibility": "private"}, "error": None,
            "progress": {"stage": "finished", "completed_steps": 9, "total_steps": 9, "collectors": collectors},
            "result": {"url": "https://login.example.co.uk/account", "domain": "login.example.co.uk", "root_domain": "example.co.uk",
                       "resolved_ips": ["8.8.8.8"], "risk": risk, "status": "partial", "collectors": collectors,
                       "coverage": {"completed": 5, "applicable": 6, "total": 7},
                       "manual_ip": {"ip": "1.1.1.1", "associated_with_target": False, "used_in_score": False,
                                     "result": result("AbuseIPDB", data={"ip": "1.1.1.1", "abuse_score": 100})}}}


class Document(HTMLParser):
    def __init__(self, content):
        super().__init__()
        self.tags = []
        self.words = []
        self.feed(content)

    def handle_starttag(self, tag, attributes):
        self.tags.append((tag, dict(attributes)))

    def handle_data(self, data):
        self.words.append(data)


def test_report_preserves_saved_score_provenance_and_manual_ip_separation():
    job = saved_job()
    original = deepcopy(job)
    report = build_report(job)
    assert job == original
    assert report["report_type"] == "final"
    assert "MEDIUM" in report["executive_summary"]
    assert "incomplete" in report["executive_summary"]
    assert report["investigation"]["result"]["risk"] == job["result"]["risk"]
    manual = [item for item in report["indicators"] if item["value"] == "1.1.1.1"]
    assert len(manual) == 1
    assert "not associated" in manual[0]["relationship"]
    assert all(item["classification"] == "observed" for item in report["indicators"])
    assert any(gap["source"] == "crt.sh" and gap["status"] == "error" for gap in report["evidence_gaps"])


def test_html_report_has_assessment_inventory_breakdown_and_evidence():
    document = Document(render_html(build_report(saved_job())))
    text = " ".join(document.words)
    for heading in ("Executive assessment", "Investigation record", "Observed indicators and context",
                    "Score breakdown", "Source coverage and provenance", "Recommended analyst follow-up",
                    "Missing, pending, and skipped evidence", "Saved source evidence", "Limitations"):
        assert heading in text
    assert "hxxps://login[.]example[.]co[.]uk/account" in text
    assert "8[.]8[.]8[.]8" in text
    assert "Additional manually supplied IP" in text
    assert "not a digital signature" in text
    assert "Provider request timed out." in text


@pytest.mark.parametrize("state", ["queued", "running", "failed", "interrupted"])
def test_unfinished_snapshots_never_invent_a_verdict(state):
    job = saved_job()
    job.update(state=state, result=None)
    report = build_report(job)
    assert report["report_type"] == "interim"
    assert "No final risk assessment is available" in report["executive_summary"]
    rendered = " ".join(Document(render_html(report)).words)
    assert "Final risk assessment" in rendered
    assert "Not available" in rendered
    assert "Observed score" not in rendered
    assert "LOW" not in report["executive_summary"]


def test_snapshot_digest_is_stable_and_detects_changed_evidence():
    job = saved_job()
    first = build_report(job)
    second = build_report(job)
    assert first["snapshot_sha256"] == second["snapshot_sha256"] == snapshot_digest(job)
    job["result"]["risk"]["score"] += 1
    assert build_report(job)["snapshot_sha256"] != first["snapshot_sha256"]


def test_json_export_retains_machine_readable_values_and_roundtrips():
    job = saved_job()
    job["result"]["collectors"]["whois"]["data"]["registrar"] = "Prüfung <example>"
    report = build_report(job)
    restored = json.loads(render_json(report))
    assert restored == report
    assert restored["investigation"] == job
    assert any(item["value"].startswith("https://") for item in restored["indicators"])


def test_hostile_values_are_inert_text_in_every_report_section():
    payload = '</pre><script>alert(1)</script><img src="https://attacker.example/" onerror="alert(1)">'
    job = saved_job()
    job["url"] = "https://example.com/?q=" + payload
    job["result"]["risk"]["label"] = payload
    job["result"]["risk"]["contributions"][0]["explanation"] = payload
    job["result"]["collectors"]["whois"]["data"]["registrar"] = payload
    job["result"]["collectors"]["crtsh"]["error"]["message"] = payload
    job["error"] = {"message": payload}
    document = Document(render_html(build_report(job)))
    assert not any(tag in {"script", "img", "iframe", "a", "form", "object", "embed", "link"} for tag, _ in document.tags)
    assert not any(attribute.startswith("on") for _, attrs in document.tags for attribute in attrs)
    assert payload in " ".join(document.words)
    assert any(tag == "meta" and attrs.get("http-equiv") == "Content-Security-Policy" for tag, attrs in document.tags)


def test_pending_sources_keep_analysis_ids_and_have_follow_up():
    job = saved_job()
    job["result"]["collectors"]["virustotal"] = unavailable("VirusTotal", "analysis_pending", "Still processing",
        status="pending", data={"analysis_id": "saved-analysis-id"})
    report = build_report(job)
    assert any(gap["status"] == "pending" for gap in report["evidence_gaps"])
    assert any("does not poll or resubmit" in action for action in report["follow_up"])
    assert "saved-analysis-id" in render_html(report)


def test_analysis_age_is_a_report_gap_even_when_the_lookup_succeeded():
    job = saved_job()
    job["result"]["collectors"]["virustotal"]["data"]["freshness"] = {
        "status": "stale", "analysis_at": "2022-06-05T00:00:00+00:00",
        "note": "Historical VirusTotal analysis; current safety is unknown."}
    original = deepcopy(job)
    report = build_report(job)
    assert any(gap["source"] == "VirusTotal" and gap["status"] == "stale" for gap in report["evidence_gaps"])
    assert "Historical VirusTotal analysis" in render_html(report)
    assert any("last analysis time" in action for action in report["follow_up"])
    assert report["investigation"] == original == job


def test_empty_checkpoint_and_failed_job_export_without_assessment():
    job = saved_job()
    job.update(state="failed", result=None, error={"message": "Investigation could not complete."})
    job["progress"]["collectors"] = {}
    report = build_report(job)
    assert len(report["evidence_gaps"]) == 7
    assert "No source evidence was collected" in render_html(report)
    assert "Investigation could not complete." in render_html(report)


def test_ip_literal_is_not_misrepresented_as_a_dns_association():
    job = saved_job()
    job["url"] = "https://8.8.8.8/"
    job["result"].update(domain="8.8.8.8", root_domain=None)
    job["result"]["collectors"]["dns"] = unavailable("Cloudflare DNS", "not_applicable", "IP literal", status="skipped")
    job["result"]["collectors"]["abuseipdb"]["data"]["association"] = "url_ip_literal"
    report = build_report(job)
    address = next(entry for entry in report["indicators"] if entry["value"] == "8.8.8.8" and entry["type"] == "IP address")
    assert address["relationship"] == "IP literal in submitted URL"
    assert not any(entry["type"] == "Registered domain" for entry in report["indicators"])


@pytest.fixture
def exports(tmp_path):
    # Read-only export tests intentionally do not start workers or providers.
    store = InvestigationStore(tmp_path / "reports.sqlite3")
    store.initialize()
    original = saved_job()
    record = store.create({**original["request"], "_urlscan_visibility": "private"}, max_pending=50)
    store.claim()
    store.save_progress(record["id"], original["progress"])
    store.complete(record["id"], original["result"])
    runner = Mock(side_effect=AssertionError("Export must not run an investigation"))
    application = create_app(db_path=store.path, runner=runner)
    client = TestClient(application)
    yield client, store, record["id"], runner
    client.close()


@pytest.mark.parametrize("format,media_type", [("html", "text/html"), ("json", "application/json")])
def test_download_headers_filenames_and_read_only_behavior(exports, format, media_type):
    client, store, identifier, runner = exports
    before = store.get(identifier)
    response = client.get(f"/investigations/{identifier}/report?format={format}")
    assert response.status_code == 200
    assert response.headers["Content-Type"].startswith(media_type)
    assert response.headers["Content-Disposition"] == f'attachment; filename="investigation-{identifier}.{format}"'
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert store.get(identifier) == before
    assert store.list()["total"] == 1
    runner.assert_not_called()
    if format == "json":
        assert response.json()["investigation"] == before
    else:
        assert "default-src 'none'" in response.headers["Content-Security-Policy"]
        assert "sandbox" in response.headers["Content-Security-Policy"]


def test_html_preview_is_inline_and_default_export_is_html(exports):
    client, _, identifier, _ = exports
    preview = client.get(f"/investigations/{identifier}/report?download=false")
    assert preview.headers["Content-Disposition"].startswith("inline;")
    assert preview.headers["Content-Type"].startswith("text/html")


def test_export_validates_missing_ids_and_format(exports):
    client, _, identifier, _ = exports
    assert client.get(f"/investigations/{uuid4()}/report").status_code == 404
    assert client.get("/investigations/not-a-uuid/report").status_code == 422
    assert client.get(f"/investigations/{identifier}/report?format=pdf").status_code == 422


def test_running_export_uses_checkpoint_without_waiting_or_finishing_job(exports):
    client, store, _, runner = exports
    job = store.create({"url": "https://example.com/"}, max_pending=50)
    store.claim()
    checkpoint = {"stage": "virustotal", "completed_steps": 1, "total_steps": 8,
                  "collectors": {"dns": result("Cloudflare DNS", data={"A": ["8.8.8.8"], "AAAA": []})}}
    store.save_progress(job["id"], checkpoint)
    response = client.get(f"/investigations/{job['id']}/report?format=json")
    assert response.status_code == 200
    report = response.json()
    assert report["report_type"] == "interim"
    assert report["investigation"]["progress"] == checkpoint
    assert report["investigation"]["result"] is None
    assert store.get(job["id"])["state"] == "running"
    runner.assert_not_called()
