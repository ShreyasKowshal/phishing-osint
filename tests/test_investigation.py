from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

import main
from collectors.common import result, unavailable


@pytest.fixture
def providers(monkeypatch):
    dns = result("Cloudflare DNS", data={"A": ["8.8.8.8"], "AAAA": ["2606:4700:4700::1111"],
                 "MX": [], "NS": [], "TXT": [], "has_mail_server": False, "record_errors": {}})
    mocks = {
        "dns_lookup": Mock(return_value=dns),
        "vt_scan": Mock(return_value=result("VirusTotal", data={"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 1, "freshness": {"status": "fresh"}})),
        "gsb_check": Mock(return_value=result("Google Safe Browsing", data={"flagged": False, "threats": []})),
        "check_ip": Mock(side_effect=lambda ip: result("AbuseIPDB", data={"ip": ip, "abuse_score": 0, "total_reports": 0})),
        "whois_lookup": Mock(return_value=result("WHOIS/RDAP", data={"domain_age_days": 365})),
        "check_domain": Mock(return_value=result("crt.sh", data={"certificates_found": 0})),
        "urlscan_scan": Mock(return_value=unavailable("URLScan", "submission_disabled", "Disabled", status="skipped")),
    }
    for name, mock in mocks.items():
        monkeypatch.setattr(main, name, mock)
    return mocks


@pytest.fixture
def client(providers):
    return TestClient(main.app)


def test_url_only_resolves_and_checks_all_associated_ips(client, providers):
    response = client.post("/investigate", json={"url": "https://login.example.co.uk:8443/"})
    assert response.status_code == 200
    data = response.json()
    assert data["root_domain"] == "example.co.uk"
    providers["dns_lookup"].assert_called_once_with("login.example.co.uk", "example.co.uk")
    assert {call.args[0] for call in providers["check_ip"].call_args_list} == set(data["resolved_ips"])
    assert data["risk"]["score"] == 0  # no MX is not phishing evidence
    assert data["risk"]["label"] == "LOW"
    assert data["risk"]["coverage"]["completed"] == 4
    assert data["status"] == "complete"
    assert data["coverage"] == {"completed": 6, "applicable": 6, "total": 7}
    providers["vt_scan"].assert_called_once_with(data["url"], submit=False)


def test_unrelated_manual_ip_never_changes_target_score(client, providers):
    providers["check_ip"].side_effect = lambda ip: result("AbuseIPDB", data={
        "ip": ip, "abuse_score": 100 if ip == "1.1.1.1" else 0, "total_reports": 5})
    data = client.post("/investigate", json={"url": "https://example.com", "ip": "1.1.1.1"}).json()
    assert data["risk"]["score"] == 0
    assert data["manual_ip"]["associated_with_target"] is False
    assert data["manual_ip"]["used_in_score"] is False
    assert data["manual_ip"]["result"]["data"]["abuse_score"] == 100


def test_matching_manual_ip_reuses_associated_check(client, providers):
    data = client.post("/investigate", json={"url": "https://example.com", "ip": "8.8.8.8"}).json()
    assert data["manual_ip"]["used_in_score"] is True
    assert providers["check_ip"].call_count == 2


def test_every_collector_exception_is_isolated(client, providers):
    for mock in providers.values():
        mock.side_effect = RuntimeError("secret must not appear")
    response = client.post("/investigate", json={"url": "https://example.com"})
    assert response.status_code == 200
    data = response.json()
    assert data["risk"]["label"] == "INCONCLUSIVE"
    assert data["risk"]["coverage"]["completed"] == 0
    assert data["status"] == "partial"
    assert "secret must not appear" not in response.text


def test_single_provider_failure_makes_low_assessment_inconclusive(client, providers):
    providers["vt_scan"].side_effect = RuntimeError()
    data = client.post("/investigate", json={"url": "https://example.com"}).json()
    assert data["risk"]["label"] == "INCONCLUSIVE"
    assert data["risk"]["coverage"]["missing"] == ["virustotal"]
    assert data["collectors"]["whois"]["status"] == "completed"


def test_partial_ip_failure_preserves_positive_evidence(client, providers):
    providers["check_ip"].side_effect = lambda ip: result("AbuseIPDB", data={"ip": ip, "abuse_score": 100}) if ip == "8.8.8.8" else unavailable("AbuseIPDB", "timeout", "Timed out")
    data = client.post("/investigate", json={"url": "https://example.com"}).json()
    assert data["collectors"]["abuseipdb"]["status"] == "partial"
    assert data["risk"]["score"] == 15
    assert data["risk"]["label"] == "INCONCLUSIVE"
    assert "abuseipdb" in data["risk"]["coverage"]["missing"]


def test_failed_aaaa_resolution_does_not_hide_successful_a(client, providers):
    providers["dns_lookup"].return_value["status"] = "partial"
    providers["dns_lookup"].return_value["data"]["AAAA"] = None
    data = client.post("/investigate", json={"url": "https://example.com", "submit_scans": True}).json()
    assert data["resolved_ips"] == ["8.8.8.8"]
    assert data["collectors"]["abuseipdb"]["status"] == "partial"
    assert data["submission"]["enabled"] is False


def test_nonpublic_dns_answers_are_not_investigated(client, providers):
    providers["dns_lookup"].return_value["data"].update(A=["127.0.0.1", "8.8.8.8"], AAAA=[])
    data = client.post("/investigate", json={"url": "https://example.com", "submit_scans": True}).json()
    providers["check_ip"].assert_called_once_with("8.8.8.8")
    assert data["collectors"]["abuseipdb"]["data"]["excluded_ips"] == ["127.0.0.1"]
    assert data["submission"]["enabled"] is False


def test_ip_lookup_limit_is_visible_and_makes_coverage_partial(client, providers):
    addresses = [f"8.8.8.{n}" for n in range(1, 8)]
    providers["dns_lookup"].return_value["data"].update(A=addresses, AAAA=[])
    data = client.post("/investigate", json={"url": "https://example.com"}).json()
    assert providers["check_ip"].call_count == main.MAX_ASSOCIATED_IPS
    assert len(data["collectors"]["abuseipdb"]["data"]["omitted_ips"]) == 2
    assert data["risk"]["label"] == "INCONCLUSIVE"


def test_ip_literal_checks_ip_without_domain_registration(client, providers):
    data = client.post("/investigate", json={"url": "https://8.8.8.8"}).json()
    providers["dns_lookup"].assert_not_called()
    providers["whois_lookup"].assert_not_called()
    providers["check_domain"].assert_not_called()
    providers["check_ip"].assert_called_once_with("8.8.8.8")
    assert data["root_domain"] is None
    assert data["risk"]["coverage"]["applicable"] == 3


def test_validation_happens_before_collectors(client, providers):
    response = client.post("/investigate", json={"url": "file:///etc/passwd"})
    assert response.status_code == 422
    for mock in providers.values():
        mock.assert_not_called()


def test_server_assets_and_configuration(client):
    assert client.get("/").status_code == 200
    assert client.get("/static/app.js").status_code == 200
    assert "API_KEY" not in client.get("/configuration").text
    assert client.get("/configuration").json()["urlscan_visibility"] in {"private", "public", "unlisted"}
