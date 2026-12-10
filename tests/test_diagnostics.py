import json
from datetime import datetime, timezone
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest
import requests
import collectors.common as common

from diagnostics.__main__ import KEY_NAMES, audit, main, traced_request
import diagnostics.lookup_only as lookup_guard


@pytest.fixture
def provider_http(monkeypatch):
    monkeypatch.setattr(common, "sleep", lambda seconds: None)
    for name in KEY_NAMES:
        monkeypatch.setenv(name, "private-test-credential")
    # Exercise the real collectors, workers, storage, and report endpoints.
    def send(method, url, **kwargs):
        host = urlsplit(url).hostname
        if host == "cloudflare-dns.com":
            query = kwargs["params"]["type"]
            payload = {"Status": 0, "Answer": [{"type": 1, "data": "8.8.8.8"}] if query == "A" else []}
        elif host == "api.abuseipdb.com":
            payload = {"data": {"ipAddress": kwargs["params"]["ipAddress"],
                                "abuseConfidenceScore": 0, "totalReports": 0}}
        elif host == "www.virustotal.com":
            payload = {"data": {"attributes": {"last_analysis_date": int(datetime.now(timezone.utc).timestamp()), "last_analysis_stats": {
                "malicious": 0, "suspicious": 0, "harmless": 10, "undetected": 2}}}}
        elif host == "safebrowsing.googleapis.com":
            payload = {}
        elif host == "rdap.org":
            payload = {"ldhName": "EXAMPLE.COM", "events": [{"eventAction": "registration",
                                                                     "eventDate": "1995-01-01T00:00:00Z"}]}
        elif host == "crt.sh":
            payload = [{"id": 123, "name_value": "example.com"}]
        else:
            pytest.fail("Unexpected provider or fresh scan request")
        return Mock(status_code=200, json=Mock(return_value=payload))
    http = Mock(side_effect=send)
    monkeypatch.setattr(requests, "request", http)
    return http, send


def test_audit_cli_preserves_exports_and_restart_without_rerunning(provider_http, tmp_path, capsys):
    output = tmp_path / "audit"
    assert main(["--output-dir", str(output)]) == 0
    summary = json.loads((output / "audit-summary.json").read_text())
    assert summary["passed"] and all(summary["checks"].values())
    assert summary["source_coverage"] == {"completed": 6, "applicable": 6, "total": 7}
    assert summary["sources"]["urlscan"]["error"]["code"] == "submission_disabled"
    assert len(summary["requests"]) == provider_http[0].call_count == 10
    assert "private-test-credential" not in (output / "audit-summary.json").read_text()
    assert "PASS" in capsys.readouterr().out


@pytest.mark.parametrize("host,source,label", [
    ("crt.sh", "crtsh", "LOW"),
    ("safebrowsing.googleapis.com", "google_safe_browsing", "INCONCLUSIVE"),
])
@pytest.mark.parametrize("failure,code", [(429, "rate_limited"), (503, "http_error"),
                                          ("timeout", "timeout"), ("malformed", "invalid_response")])
def test_provider_failures_survive_saved_exports_and_restart(
        provider_http, tmp_path, host, source, label, failure, code):
    http, normal = provider_http
    def send(method, url, **kwargs):
        if urlsplit(url).hostname != host:
            return normal(method, url, **kwargs)
        if failure == "timeout":
            raise requests.Timeout("private-test-credential")
        if failure == "malformed":
            return Mock(status_code=200, json=Mock(side_effect=ValueError("private-test-credential")))
        return Mock(status_code=failure, text="private-test-credential")
    http.side_effect = send
    summary = audit(tmp_path / "audit")
    assert not summary["passed"]
    assert summary["job_state"] == "completed" and summary["evidence_status"] == "partial"
    assert summary["sources"][source]["error"]["code"] == code
    assert all(value for key, value in summary["checks"].items() if key != "all_applicable_sources_completed")
    report = json.loads((tmp_path / "audit/investigation.json").read_text(encoding="utf-8"))
    saved = report["investigation"]["result"]
    assert saved["risk"]["label"] == label
    assert saved["risk"]["score"] == 0
    assert "incomplete" in report["executive_summary"]
    assert any(gap["status"] == "error" for gap in report["evidence_gaps"])
    html = (tmp_path / "audit/investigation.html").read_text(encoding="utf-8")
    assert saved["collectors"][source]["error"]["message"] in html
    for path in (tmp_path / "audit").glob("*.json"):
        assert "private-test-credential" not in path.read_text(encoding="utf-8")
    assert "private-test-credential" not in html


@pytest.mark.parametrize("method,url", [
    ("POST", "https://www.virustotal.com/api/v3/urls"),
    ("POST", "https://urlscan.io/api/v1/scan/"),
    ("GET", "https://unknown.example/?key=secret"),
    ("GET", "http://crt.sh/"),
])
def test_audit_blocks_unexpected_requests_before_sending(method, url):
    request, trace = Mock(), []
    with pytest.raises(requests.RequestException):
        traced_request(request, trace)(method, url)
    request.assert_not_called()
    assert trace[0]["blocked"] is True
    assert "secret" not in str(trace)


def test_existing_output_is_preserved_without_provider_requests(provider_http, tmp_path, capsys):
    sentinel = tmp_path / "keep.txt"
    sentinel.write_text("keep")
    assert main(["--output-dir", str(tmp_path)]) == 2
    provider_http[0].assert_not_called()
    assert sentinel.read_text() == "keep"
    assert "already exists" in capsys.readouterr().err


def test_partial_audit_cli_returns_failure_exit_code(provider_http, tmp_path, capsys):
    http, normal = provider_http
    http.side_effect = lambda method, url, **kwargs: (
        Mock(status_code=502) if urlsplit(url).hostname == "crt.sh" else normal(method, url, **kwargs))
    assert main(["--output-dir", str(tmp_path / "audit")]) == 1
    assert "PARTIAL OR FAILED" in capsys.readouterr().out


def test_optional_vt_pacing_spaces_live_requests_without_replaying_them(monkeypatch):
    clock = Mock(side_effect=[100, 102, 116])
    delay = Mock()
    monkeypatch.setattr(lookup_guard, "monotonic", clock)
    monkeypatch.setattr(lookup_guard, "sleep", delay)
    request = Mock(return_value=Mock(status_code=200))
    trace = []
    send = traced_request(request, trace, vt_interval=16)
    send("GET", "https://www.virustotal.com/api/v3/urls/fixture")
    send("GET", "https://www.virustotal.com/api/v3/urls/another-fixture")
    delay.assert_called_once_with(14)
    assert request.call_count == len(trace) == 2
