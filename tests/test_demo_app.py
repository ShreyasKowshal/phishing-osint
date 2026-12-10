import json
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from demo_app import SCENARIOS, create_demo_app, scenario, seed_demo
from evaluation.core import EvaluationError, evaluate_manifest
from reports import snapshot_digest


def test_demo_scenarios_explain_warnings_age_gaps_and_unrelated_ip():
    high = scenario("high-risk")["result"]
    assert high["risk"]["label"] == "HIGH" and high["risk"]["score"] == 70
    assert scenario("stale-evidence")["result"]["risk"]["label"] == "INCONCLUSIVE"
    gap = scenario("provider-gap")["result"]
    assert gap["status"] == "partial" and gap["risk"]["label"] == "INCONCLUSIVE"
    manual = scenario("manual-ip")["result"]
    assert manual["risk"]["score"] == 0 and manual["risk"]["label"] == "LOW"
    assert manual["manual_ip"]["result"]["data"]["abuse_score"] == 100
    assert manual["manual_ip"]["used_in_score"] is False
    assert all(scenario(name)["result"]["synthetic_fixture"] for name in SCENARIOS)


def test_demo_seed_is_repeatable_and_refuses_unrelated_existing_data(tmp_path):
    database, first = seed_demo(tmp_path / "demo")
    assert database.exists()
    assert seed_demo(tmp_path / "demo")[1] == first
    with pytest.raises(ValueError, match="not an owned demo"):
        seed_demo(tmp_path)
    index = json.loads((tmp_path / "demo/demo-index.json").read_text())
    index["cases"]["high-risk"]["snapshot_sha256"] = "tampered"
    (tmp_path / "demo/demo-index.json").write_text(json.dumps(index))
    with pytest.raises(ValueError, match="not overwritten"):
        seed_demo(tmp_path / "demo")


def test_demo_serves_actual_dashboard_reports_and_graph_without_live_calls(tmp_path):
    app = create_demo_app(tmp_path / "demo")
    with TestClient(app) as client:
        root = client.get("/")
        assert root.status_code == 200 and "SYNTHETIC DEMONSTRATION" in root.text
        assert "#investigateForm {display:none;}" in root.text
        assert client.get("/static/app.js").status_code == 200
        assert client.get("/investigations").json()["total"] == 4
        identifier = app.state.demo_index["cases"]["high-risk"]["id"]
        job = client.get("/investigations/" + identifier).json()
        report = client.get(f"/investigations/{identifier}/report?format=json").json()
        assert report["executive_summary"].startswith("SYNTHETIC FIXTURE")
        assert report["snapshot_sha256"] == snapshot_digest(job)
        html = client.get(f"/investigations/{identifier}/report?format=html&download=false")
        assert "SYNTHETIC FIXTURE" in html.text
        graph = client.get(f"/investigations/{identifier}/correlation").json()
        assert any(node["type"] == "ct_entry" for node in graph["nodes"])


@pytest.mark.parametrize("path", ["/investigations", "/investigate"])
def test_demo_blocks_submission_including_legacy_endpoint(tmp_path, path):
    with TestClient(create_demo_app(tmp_path / "demo")) as client:
        response = client.post(path, json={"url": "https://example.com/", "submit_scans": True})
        assert response.status_code == 405 and "read-only" in response.json()["detail"]
        assert client.get("/investigations").json()["total"] == 4


def test_exported_database_demo_cannot_be_presented_as_a_real_labeled_dataset(tmp_path):
    app = create_demo_app(tmp_path / "demo")
    identifier = app.state.demo_index["cases"]["high-risk"]["id"]
    with TestClient(app) as client:
        document = client.get(f"/investigations/{identifier}/report?format=json").json()
    report = tmp_path / "report.json"
    report.write_text(json.dumps(document))
    manifest = {"schema_version": "1.0", "dataset_id": "misrepresented-demo", "kind": "labeled", "split": "test",
                "description": "Regression test only.", "cases": [{"id": "case", "report": "report.json", "label": "phishing",
                "label_source": "Placeholder provenance for an offline rejection test.", "labeled_at": "2026-01-01T00:00:00Z"}]}
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest))
    with pytest.raises(EvaluationError, match="Marked synthetic"):
        evaluate_manifest(path)
