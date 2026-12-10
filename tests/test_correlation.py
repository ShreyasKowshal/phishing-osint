from copy import deepcopy
from unittest.mock import Mock
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest

import main
from collectors.common import result, unavailable
from correlation import MAX_GRAPH_EDGES, MAX_GRAPH_NODES, build_correlation, related_investigations
from reports import build_report, render_html
from storage import InvestigationStore
from targets import certificate_name_matches


def job(host="login.example.com", root="example.com", ips=None, certificate_id="123"):
    ips = ["8.8.8.8"] if ips is None else ips
    sources = {
        "dns": result("Cloudflare DNS", data={"domain": host, "root_domain": root, "A": ips, "AAAA": []}),
        "abuseipdb": result("AbuseIPDB", data={"resolved_ips": ips, "checks": {
            address: result("AbuseIPDB", data={"ip": address, "abuse_score": 50}) for address in ips}, "association": "hostname_dns"}),
        "virustotal": result("VirusTotal", data={"malicious": 5, "suspicious": 0}),
        "google_safe_browsing": result("Google Safe Browsing", data={"flagged": True, "threats": [{"threat_type": "SOCIAL_ENGINEERING"}]}),
        "whois": result("WHOIS/RDAP", data={"domain": root, "domain_age_days": 10}),
        "crtsh": result("crt.sh", data={"query_domain": root, "certificates": [{"id": certificate_id,
            "dns_names": [root, "*." + root], "issuer": "Shared CA", "not_before": "2026-01-01T00:00:00"}]}),
        "urlscan": unavailable("URLScan", "submission_disabled", "Disabled", status="skipped"),
    }
    timestamp = "2026-12-09T10:00:00+00:00"
    evidence = {"url": f"https://{host}/", "domain": host, "root_domain": root, "resolved_ips": ips,
        "collectors": sources, "status": "complete", "manual_ip": None,
        "risk": {"score": 80, "label": "CRITICAL", "assessment_status": "complete", "contributions": [],
                 "coverage": {"completed": 4, "applicable": 4, "missing": []}}}
    return {"id": str(uuid4()), "url": evidence["url"], "created_at": timestamp, "updated_at": timestamp,
        "started_at": timestamp, "finished_at": timestamp, "state": "completed", "error": None,
        "request": {"url": evidence["url"], "ip": None, "submit_scans": False},
        "progress": {"collectors": sources, "stage": "finished", "completed_steps": 8, "total_steps": 8}, "result": evidence}


def test_graph_connects_only_observed_target_entities_with_provenance():
    saved = job()
    original = deepcopy(saved)
    graph = build_correlation(saved)
    assert graph == build_correlation(saved)
    assert saved == original
    assert {edge["relation"] for edge in graph["edges"]} == {"url_host", "registered_domain", "dns_resolves_to", "ct_query_record", "ct_lists_name", "ct_name_match"}
    assert all(edge["evidence"] and edge["explanation"] for edge in graph["edges"])
    assert all(node["evidence"] for node in graph["nodes"])
    assert all(finding["additional_risk_points"] == 0 for finding in graph["findings"])
    assert {finding["rule"] for finding in graph["findings"]} == {"url_source_agreement", "url_and_associated_ip", "url_and_recent_registration"}
    assert any("overlap" in finding["explanation"] for finding in graph["findings"])


def test_manual_ip_is_context_not_a_dns_edge_or_history_join():
    saved = job(ips=["8.8.8.8"])
    saved["request"]["ip"] = "1.1.1.1"
    saved["result"]["collectors"]["abuseipdb"]["data"]["checks"]["1.1.1.1"] = result("AbuseIPDB", data={"ip": "1.1.1.1", "abuse_score": 100})
    graph = build_correlation(saved)
    manual = next(node for node in graph["nodes"] if node["type"] == "ip" and node["value"] == "1.1.1.1")
    connected = [edge for edge in graph["edges"] if edge["target"] == manual["id"]]
    assert {edge["relation"] for edge in connected} == {"manual_input"}
    assert connected[0]["basis"] == "context"
    assert not any("1.1.1.1" in finding["explanation"] for finding in graph["findings"])
    other = job("other.example.net", "example.net", ips=["1.1.1.1"], certificate_id="999")
    assert related_investigations(saved, [other]) == []


def test_expanded_and_compressed_ipv6_are_exact_matches():
    first, second = job(certificate_id="123"), job("other.example.net", "example.net", certificate_id="999")
    first["result"]["collectors"]["dns"]["data"].update(A=[], AAAA=["2606:4700:4700:0000:0000:0000:0000:1111"])
    second["result"]["collectors"]["dns"]["data"].update(A=[], AAAA=["2606:4700:4700::1111"])
    matches = related_investigations(first, [second])
    assert len(matches) == 1
    assert matches[0]["shared_observations"][0]["value"] == "2606:4700:4700::1111"


@pytest.mark.parametrize("status", ["error", "skipped", "pending"])
def test_failed_dns_cannot_establish_association(status):
    saved = job()
    saved["result"]["collectors"]["dns"]["status"] = status
    graph = build_correlation(saved)
    assert not any(edge["relation"] == "dns_resolves_to" for edge in graph["edges"])
    assert not any(finding["rule"] == "url_and_associated_ip" for finding in graph["findings"])


def test_partial_dns_retains_successful_public_answers():
    saved = job(ips=["8.8.8.8", "127.0.0.1", "not-an-ip"])
    saved["result"]["collectors"]["dns"].update(status="partial")
    saved["result"]["collectors"]["dns"]["data"]["AAAA"] = None
    graph = build_correlation(saved)
    assert {node["value"] for node in graph["nodes"] if node["type"] == "ip"} == {"8.8.8.8"}


def test_dns_for_other_hostname_does_not_create_a_target_link():
    saved = job()
    saved["result"]["collectors"]["dns"]["data"]["domain"] = "unrelated.example.org"
    assert not any(edge["relation"] == "dns_resolves_to" for edge in build_correlation(saved)["edges"])


def test_reputation_for_wrong_ip_or_unknown_registration_domain_does_not_join():
    saved = job()
    sources = saved["result"]["collectors"]
    sources["abuseipdb"]["data"]["checks"]["8.8.8.8"]["data"]["ip"] = "1.1.1.1"
    sources["whois"]["data"]["domain"] = "unrelated.example.org"
    assert {finding["rule"] for finding in build_correlation(saved)["findings"]} == {"url_source_agreement"}


@pytest.mark.parametrize("name,hostname,expected", [
    ("*.example.com", "login.example.com", True),
    ("*.example.com", "example.com", False),
    ("*.example.com", "a.login.example.com", False),
    ("example.com", "evil-example.com", False),
    ("LOGIN.EXAMPLE.COM.", "login.example.com", True),
    ("bücher.de", "xn--bcher-kva.de", True),
    ("*example.com", "login.example.com", False),
    ("<script>alert(1)</script>", "login.example.com", False),
])
def test_certificate_name_comparisons_are_conservative(name, hostname, expected):
    assert certificate_name_matches(name, hostname) is expected


def test_shared_ct_entry_matches_but_shared_issuer_does_not():
    first = job(ips=["8.8.8.8"])
    second = job("other.example.net", "example.net", ips=["1.1.1.1"], certificate_id="00123")
    matches = related_investigations(first, [second])
    assert [item["type"] for item in matches[0]["shared_observations"]] == ["crtsh_entry"]
    second["result"]["collectors"]["crtsh"]["data"]["certificates"][0]["id"] = "999"
    assert related_investigations(first, [second]) == []


@pytest.mark.parametrize("field,value", [("query_domain", "unrelated.example.org"), ("dns_names", ["evil-example.com"])])
def test_unrelated_certificate_names_or_query_do_not_establish_shared_entry(field, value):
    first, second = job(), job("other.example.net", "example.net", ips=["1.1.1.1"])
    data = first["result"]["collectors"]["crtsh"]["data"]
    if field == "query_domain":
        data[field] = value
    else:
        data["certificates"][0][field] = value
    assert related_investigations(first, [second]) == []
    assert not any(edge["relation"] == "ct_name_match" for edge in build_correlation(first)["edges"])


def test_legacy_certificate_summary_never_invents_records():
    saved = job()
    saved["result"]["collectors"]["crtsh"]["data"] = {"certificates_found": 20, "issuers": ["Shared CA"]}
    graph = build_correlation(saved)
    assert not any(node["type"] in {"ct_entry", "certificate_name"} for node in graph["nodes"])
    assert graph["certificate_coverage"]["legacy_summary_only"] is True


def test_no_url_warning_means_no_conjunctive_findings():
    saved = job()
    saved["result"]["collectors"]["virustotal"]["data"]["malicious"] = 0
    saved["result"]["collectors"]["google_safe_browsing"]["status"] = "pending"
    assert build_correlation(saved)["findings"] == []


def test_ip_literal_is_associated_without_inventing_dns_or_domain():
    saved = job()
    saved["url"] = "https://8.8.8.8/"
    saved["result"]["collectors"]["dns"] = unavailable("Cloudflare DNS", "not_applicable", "IP literal", status="skipped")
    graph = build_correlation(saved)
    assert not any(edge["relation"] == "dns_resolves_to" for edge in graph["edges"])
    assert not any(node["type"] == "domain" for node in graph["nodes"])
    assert any(node["type"] == "ip" and node["value"] == "8.8.8.8" for node in graph["nodes"])


def test_interim_graph_uses_checkpoint_without_final_result():
    saved = job()
    saved.update(result=None, state="running")
    graph = build_correlation(saved)
    assert any(edge["relation"] == "dns_resolves_to" for edge in graph["edges"])
    assert saved["result"] is None


def test_graph_limits_are_explicit_and_never_leave_dangling_edges():
    saved = job(ips=[f"8.10.{number // 250}.{number % 250 + 1}" for number in range(150)])
    graph = build_correlation(saved)
    assert len(graph["nodes"]) <= MAX_GRAPH_NODES
    assert len(graph["edges"]) <= MAX_GRAPH_EDGES
    assert graph["truncation"]["omitted_nodes"] > 0
    assert graph["truncation"]["omitted_edges"] > 0
    ids = {node["id"] for node in graph["nodes"]}
    assert all(edge["source"] in ids and edge["target"] in ids for edge in graph["edges"])


def test_related_history_ignores_self_and_unfinished_candidates():
    saved, other = job(), job()
    other["state"] = "running"
    assert related_investigations(saved, [saved, other]) == []


def seed(store, saved):
    receipt = store.create(saved["request"], max_pending=50)
    store.claim()
    store.save_progress(receipt["id"], saved["progress"])
    store.complete(receipt["id"], saved["result"])
    return receipt["id"]


def test_correlation_endpoint_compares_saved_history_without_writes_or_provider_calls(tmp_path):
    store = InvestigationStore(tmp_path / "correlation.sqlite3")
    store.initialize()
    identifier = seed(store, job())
    related_id = seed(store, job("other.example.net", "example.net", certificate_id="999"))
    runner = Mock(side_effect=AssertionError("No runner during read"))
    client = TestClient(main.create_app(db_path=store.path, runner=runner))
    before = store.get(identifier)
    response = client.get(f"/investigations/{identifier}/correlation")
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    graph = response.json()
    assert graph["related_investigations"][0]["id"] == related_id
    assert graph["history_scope"]["compared"] == 1
    assert store.get(identifier) == before
    assert store.list()["total"] == 2
    assert client.get(f"/investigations/{identifier}/correlation?include_related=false").json()["history_scope"] is None
    assert client.get(f"/investigations/{uuid4()}/correlation").status_code == 404
    assert client.get("/investigations/invalid/correlation").status_code == 422
    assert client.get(f"/investigations/{identifier}/correlation?include_related=invalid").status_code == 422
    runner.assert_not_called()
    client.close()


def test_history_comparison_window_is_bounded_and_disclosed(tmp_path, monkeypatch):
    store = InvestigationStore(tmp_path / "correlation.sqlite3")
    store.initialize()
    identifier = seed(store, job())
    seed(store, job())
    newest = seed(store, job())
    monkeypatch.setattr(main, "HISTORY_COMPARISON_LIMIT", 1)
    client = TestClient(main.create_app(db_path=store.path))
    graph = client.get(f"/investigations/{identifier}/correlation").json()
    assert graph["history_scope"] == {"compared": 1, "available": 2, "limit": 1, "truncated": True}
    assert [item["id"] for item in graph["related_investigations"]] == [newest]
    client.close()


def test_report_contains_within_snapshot_correlation_without_recomputing_score():
    saved = job()
    before = deepcopy(saved)
    report = build_report(saved)
    assert report["schema_version"] == "1.1"
    assert report["correlation"]["findings"]
    assert "related_investigations" not in report["correlation"]
    assert "Correlated evidence" in render_html(report)
    assert "Evidence relationships" in render_html(report)
    assert saved == before
