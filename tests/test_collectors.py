from datetime import datetime
from unittest.mock import Mock

import pytest
import requests

from collectors import abuseipdb, crtsh, dns_lookup, safebrowsing, urlscan, virustotal, whois_lookup
from collectors.common import request_json
from config import REQUEST_TIMEOUT
import collectors.common as common


def response(payload=None, status=200):
    return Mock(status_code=status, json=Mock(return_value=payload))


@pytest.fixture
def http(monkeypatch):
    mock = Mock()
    monkeypatch.setattr(requests, "request", mock)
    for key in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "GOOGLE_SAFE_BROWSING_API_KEY", "URLSCAN_API_KEY"):
        monkeypatch.setenv(key, "test-key-not-a-real-secret")
    monkeypatch.setattr(virustotal, "POLL_INTERVAL", 0)
    monkeypatch.setattr(urlscan, "POLL_INTERVAL", 0)
    return mock


@pytest.mark.parametrize("status,code", [(429, "rate_limited"), (401, "authentication_error"), (403, "authentication_error"), (500, "http_error")])
def test_provider_http_errors_are_structured_without_raw_body(http, status, code):
    http.return_value = response(status=status)
    http.return_value.text = "sensitive provider body"
    data = safebrowsing.check_url("https://example.com/")
    assert data["status"] == "error"
    assert data["error"]["code"] == code
    assert "sensitive" not in str(data)
    assert datetime.fromisoformat(data["collected_at"]).tzinfo is not None


@pytest.mark.parametrize("exception,code", [(requests.Timeout("secret"), "timeout"), (requests.ConnectionError("secret"), "connection_error"), (ValueError("secret"), "invalid_response")])
def test_provider_exceptions_do_not_leak_credentials(http, exception, code):
    http.side_effect = exception
    data = safebrowsing.check_url("https://example.com/")
    assert data["error"]["code"] == code
    assert "secret" not in str(data)


@pytest.mark.parametrize("module,function,key,arg", [
    (abuseipdb, "check_ip", "ABUSEIPDB_API_KEY", "8.8.8.8"),
    (safebrowsing, "check_url", "GOOGLE_SAFE_BROWSING_API_KEY", "https://example.com/"),
    (virustotal, "scan_url", "VIRUSTOTAL_API_KEY", "https://example.com/"),
])
def test_missing_keys_do_not_send_requests(http, monkeypatch, module, function, key, arg):
    monkeypatch.delenv(key)
    data = getattr(module, function)(arg)
    assert data["error"]["code"] == "missing_api_key"
    http.assert_not_called()


def test_all_http_requests_have_explicit_timeouts(http):
    http.return_value = response({})
    request_json("GET", "https://example.com/")
    assert http.call_args.kwargs["timeout"] == REQUEST_TIMEOUT


def test_dns_filters_cname_and_queries_correct_domains(http):
    types = {"A": 1, "AAAA": 28, "MX": 15, "NS": 2, "TXT": 16}
    def answer(*args, **kwargs):
        kind = kwargs["params"]["type"]
        values = {"A": "8.8.8.8", "AAAA": "2606:4700:4700::1111", "MX": "10 mail.example.co.uk.", "NS": "ns.example.co.uk.", "TXT": '"v=spf1 -all"'}
        return response({"Status": 0, "Answer": [{"type": 5, "data": "alias.example.com."}, {"type": types[kind], "data": values[kind]}]})
    http.side_effect = answer
    data = dns_lookup.lookup("login.example.co.uk", "example.co.uk")
    assert data["status"] == "completed"
    assert data["data"]["A"] == ["8.8.8.8"]
    assert data["data"]["AAAA"] == ["2606:4700:4700::1111"]
    for call in http.call_args_list:
        query = call.kwargs["params"]
        assert query["name"] == ("login.example.co.uk" if query["type"] in {"A", "AAAA"} else "example.co.uk")


def test_dns_failure_is_unknown_not_missing_mail(http):
    def answer(*args, **kwargs):
        if kwargs["params"]["type"] == "MX":
            raise requests.Timeout()
        return response({"Status": 0, "Answer": []})
    http.side_effect = answer
    data = dns_lookup.lookup("example.com", "example.com")
    assert data["status"] == "partial"
    assert data["data"]["MX"] is None
    assert data["data"]["has_mail_server"] is None
    assert data["data"]["record_errors"]["MX"]["code"] == "timeout"


def test_dns_nxdomain_is_an_error(http):
    http.return_value = response({"Status": 3})
    data = dns_lookup.lookup("example.com")
    assert data["status"] == "error"
    assert data["data"]["A"] is None
    assert data["data"]["record_errors"]["A"]["code"] == "dns_nxdomain"


def test_null_mx_does_not_indicate_mail_service(http):
    http.return_value = response({"Status": 0, "Answer": [{"type": 15, "data": "0 ."}]})
    assert dns_lookup.lookup("example.com")["data"]["has_mail_server"] is False


def test_vt_queued_analysis_never_becomes_clean(http):
    http.side_effect = [response({"data": {"id": "test-analysis"}})] + [response({"data": {"attributes": {"status": "queued", "stats": {}}}})] * virustotal.POLL_ATTEMPTS
    data = virustotal.scan_url("https://example.com/", submit=True)
    assert data["status"] == "pending"
    assert "malicious" not in data["data"]


def test_vt_polls_until_completed(http):
    stats = {"malicious": 3, "suspicious": 1, "harmless": 5, "undetected": 40}
    http.side_effect = [response({"data": {"id": "test-analysis"}}),
                        response({"data": {"attributes": {"status": "in-progress"}}}),
                        response({"data": {"attributes": {"status": "completed", "stats": stats}}})]
    data = virustotal.scan_url("https://example.com/", submit=True)
    assert data["status"] == "completed"
    assert data["data"]["malicious"] == 3
    assert http.call_count == 3


def test_vt_lookup_does_not_submit(http):
    http.return_value = response({"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 10, "undetected": 2}}}})
    assert virustotal.scan_url("https://example.com/")["status"] == "completed"
    assert all(call.args[0] == "GET" for call in http.call_args_list)


def test_vt_successful_lookup_preserves_old_analysis_age(http):
    http.return_value = response({"data": {"attributes": {"last_analysis_date": 1654383100,
        "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 84, "undetected": 11}}}})
    data = virustotal.scan_url("https://example.com/")
    assert data["status"] == "completed"
    assert data["data"]["analysis_date"] == 1654383100
    assert data["data"]["freshness"]["status"] == "stale"
    http.assert_called_once()


def test_rdap_de_uses_documented_fixed_registry_route_after_bootstrap_404(http):
    http.side_effect = [response(status=404), response({"ldhName": "example.de", "events": []})]
    data = whois_lookup.lookup("example.de")
    assert data["status"] == "completed"
    assert data["data"]["rdap_route"] == "rdap.denic.de"
    assert data["data"]["domain_age_days"] is None
    assert "unknown" in data["data"]["age_note"]
    assert http.call_args_list[1].args == ("GET", "https://rdap.denic.de/domain/example.de")


@pytest.mark.parametrize("domain,calls", [("example.de", 2), ("example.gh", 1)])
def test_rdap_404_stays_unknown_rather_than_implying_unregistered(http, domain, calls):
    http.return_value = response(status=404)
    data = whois_lookup.lookup(domain)
    assert data["error"]["code"] == "rdap_unavailable"
    assert "does not establish" in data["error"]["message"]
    assert http.call_count == calls


def test_rdap_refuses_registration_data_for_another_domain(http):
    http.return_value = response({"ldhName": "different.com", "events": []})
    assert whois_lookup.lookup("example.com")["error"]["code"] == "invalid_response"


@pytest.mark.parametrize("status", [True, "3", -1, 100])
def test_invalid_dns_status_is_not_echoed_as_a_resolver_fact(http, status):
    http.return_value = response({"Status": status})
    data = dns_lookup.lookup("example.com")
    assert data["data"]["record_errors"]["A"]["code"] == "invalid_response"


def test_vt_missing_counts_are_not_assumed_zero(http):
    http.return_value = response({"data": {"attributes": {"last_analysis_stats": {}}}})
    assert virustotal.scan_url("https://example.com/")["status"] == "error"


def test_urlscan_default_never_submits(http):
    assert urlscan.scan_url("https://example.com/")["status"] == "skipped"
    http.assert_not_called()


def test_urlscan_pending_is_bounded_and_uses_fixed_origin(http, monkeypatch):
    monkeypatch.delenv("URLSCAN_VISIBILITY", raising=False)
    scan_id = "12345678-1234-1234-1234-123456789abc"
    http.side_effect = [response({"uuid": scan_id, "api": "https://attacker.example/steal-key"}, status=201)] + [response(status=404)] * urlscan.POLL_ATTEMPTS
    data = urlscan.scan_url("https://example.com/", submit=True)
    assert data["status"] == "pending"
    assert http.call_count == 1 + urlscan.POLL_ATTEMPTS
    assert http.call_args_list[0].kwargs["json"]["visibility"] == "private"
    assert all(call.args[1].startswith("https://urlscan.io/") for call in http.call_args_list)


def test_urlscan_private_rejection_never_falls_back_to_public(http, monkeypatch):
    monkeypatch.setenv("URLSCAN_VISIBILITY", "private")
    http.return_value = response(status=403)
    assert urlscan.scan_url("https://example.com/", submit=True)["status"] == "error"
    assert http.call_count == 1


def test_saved_visibility_overrides_current_server_setting(http, monkeypatch):
    monkeypatch.setenv("URLSCAN_VISIBILITY", "public")
    http.return_value = response(status=403)
    urlscan.scan_url("https://example.com/", submit=True, visibility="private")
    assert http.call_args.kwargs["json"]["visibility"] == "private"


@pytest.mark.parametrize("function,args", [
    (abuseipdb.check_ip, ("8.8.8.8",)), (safebrowsing.check_url, ("https://example.com/",)),
    (crtsh.check_domain, ("example.com",)), (whois_lookup.lookup, ("example.com",)),
    (virustotal.scan_url, ("https://example.com/",)),
])
def test_malformed_provider_data_is_isolated(http, function, args):
    http.return_value = response(None)
    assert function(*args)["status"] == "error"


def test_abuseipdb_rejects_reputation_for_wrong_ip(http):
    http.return_value = response({"data": {"ipAddress": "1.1.1.1", "abuseConfidenceScore": 100, "totalReports": 50}})
    assert abuseipdb.check_ip("8.8.8.8")["status"] == "error"


def test_crtsh_preserves_ids_and_normalized_names_and_merges_duplicates(http):
    http.return_value = response([
        {"id": 123, "issuer_name": "Test CA", "not_before": "2026-01-01", "name_value": "EXAMPLE.COM\n*.Example.com\n<script>alert(1)</script>"},
        {"id": 123, "issuer_name": "Test CA", "not_before": "2026-01-01", "name_value": "login.example.com"},
    ])
    evidence = crtsh.check_domain("example.com")
    assert evidence["status"] == "completed"
    data = evidence["data"]
    assert data["query_domain"] == "example.com"
    assert data["certificates_found"] == 1
    assert data["certificates"][0]["id"] == "123"
    assert data["certificates"][0]["dns_names"] == ["*.example.com", "example.com", "login.example.com"]


def test_crtsh_detail_and_name_limits_are_visible(http):
    names = "\n".join(f"host{number}.example.com" for number in range(30))
    http.return_value = response([{"id": number + 1, "not_before": "2026-01-01", "name_value": names} for number in range(30)])
    data = crtsh.check_domain("example.com")["data"]
    assert data["certificates_found"] == 30
    assert len(data["certificates"]) == crtsh.CERTIFICATE_DETAIL_LIMIT
    assert data["details_truncated"] is True
    assert all(entry["names_truncated"] and len(entry["dns_names"]) == crtsh.CERTIFICATE_NAME_LIMIT for entry in data["certificates"])


@pytest.mark.parametrize("status", [502, 503, 504])
def test_crtsh_retries_gateway_error_once_and_recovers(http, monkeypatch, status):
    delay = Mock()
    monkeypatch.setattr(common, "sleep", delay)
    http.side_effect = [response(status=status), response([])]
    assert crtsh.check_domain("example.com")["status"] == "completed"
    assert http.call_count == 2
    assert http.call_args_list[0] == http.call_args_list[1]
    delay.assert_called_once_with(1)


def test_crtsh_repeated_gateway_failure_remains_an_explicit_error(http, monkeypatch):
    monkeypatch.setattr(common, "sleep", Mock())
    http.return_value = response(status=502)
    data = crtsh.check_domain("example.com")
    assert http.call_count == 2
    assert data["status"] == "error"
    assert data["error"] == {"code": "http_error", "message": "Provider returned HTTP 502."}


@pytest.mark.parametrize("status", [401, 403, 404, 429, 500])
def test_crtsh_does_not_retry_access_limits_or_other_http_errors(http, monkeypatch, status):
    delay = Mock()
    monkeypatch.setattr(common, "sleep", delay)
    http.return_value = response(status=status)
    assert crtsh.check_domain("example.com")["status"] == "error"
    http.assert_called_once()
    delay.assert_not_called()


def test_gateway_retry_cannot_replay_a_post(http):
    with pytest.raises(ValueError, match="GET"):
        request_json("POST", "https://example.com/", retry_gateway_error=True)
    http.assert_not_called()


@pytest.mark.parametrize("identifier", [True, None, "<script>", 0])
def test_crtsh_rejects_unusable_record_identifiers(http, identifier):
    http.return_value = response([{"id": identifier}])
    assert crtsh.check_domain("example.com")["status"] == "error"
