from copy import deepcopy
import json
from unittest.mock import Mock

import pytest

from evaluation.core import EvaluationError, evaluate_manifest
from evaluation.demo import demo_job
from evaluation.pilot import collect, freeze, load_plan, main, prepare
import evaluation.pilot as pilot
from reports import snapshot_digest


@pytest.fixture
def candidates(tmp_path):
    data = {"schema_version": "1.0", "dataset_id": "unit-test-pilot", "description": "Invented unit test labels only.",
            "cases": [{"id": f"case-{index}", "url": f"https://pilot{index}.com/", "label": label,
                       "label_source": "Invented offline unit test case; not real ground truth.",
                       "labeled_at": "2026-01-01T00:00:00Z"}
                      for index, label in enumerate(["phishing", "phishing", "benign", "benign"])]}
    path = tmp_path / "candidates.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path, data


def test_preparation_is_offline_balanced_and_order_independent(candidates, tmp_path):
    path, data = candidates
    first = prepare(path, tmp_path / "first")
    data["cases"].reverse()
    path.write_text(json.dumps(data))
    second = prepare(path, tmp_path / "second")
    one, _ = load_plan(first)
    two, _ = load_plan(second)
    assert [case.model_dump() for case in one.cases] == [case.model_dump() for case in two.cases]
    for split in ("validation", "test"):
        assert {case.label for case in one.cases if case.split == split} == {"phishing", "benign"}
    assert not (tmp_path / "first/validation").exists()


@pytest.mark.parametrize("mutation", ["domain", "campaign", "url", "id", "private", "timestamp", "one_class"])
def test_bad_or_related_candidates_are_rejected_before_outputs(candidates, tmp_path, mutation):
    path, data = candidates
    cases = data["cases"]
    if mutation == "domain":
        cases[1]["url"] = "https://login.pilot0.com/"
    elif mutation == "campaign":
        cases[0]["campaign_id"] = cases[1]["campaign_id"] = "known-campaign"
    elif mutation in {"url", "id"}:
        cases[1][mutation] = cases[0][mutation]
    elif mutation == "private":
        cases[0]["url"] = "https://127.0.0.1/"
    elif mutation == "timestamp":
        cases[0]["labeled_at"] = "2026-01-01"
    else:
        for case in cases:
            case["label"] = "phishing"
    path.write_text(json.dumps(data))
    with pytest.raises(EvaluationError):
        prepare(path, tmp_path / "bad")
    assert not (tmp_path / "bad").exists()


def test_plan_integrity_and_domain_mapping_are_checked(candidates, tmp_path):
    path = prepare(candidates[0], tmp_path / "pilot")
    data = json.loads(path.read_text())
    data["plan"]["cases"][0]["label"] = "benign"
    path.write_text(json.dumps(data))
    with pytest.raises(EvaluationError, match="fingerprint"):
        load_plan(path)
    data["plan"]["cases"][0]["domain_group"] = "wrong.com"
    data["plan_sha256"] = snapshot_digest(data["plan"])
    path.write_text(json.dumps(data))
    with pytest.raises(EvaluationError, match="domain group"):
        load_plan(path)


@pytest.fixture
def frozen_pilot(candidates, tmp_path, monkeypatch):
    path = prepare(candidates[0], tmp_path / "pilot")
    def runner(payload, progress):
        # Invented worker response solely for offline workflow regression tests.
        assert payload["submit_scans"] is False and payload["ip"] is None
        evidence = deepcopy(demo_job("unit-test")["result"])
        evidence["url"] = payload["url"]
        host, root, _ = pilot.target_details(payload["url"])
        evidence.update(domain=host, root_domain=root)
        return evidence
    mock = Mock(side_effect=runner)
    monkeypatch.setattr(pilot, "background_runner", mock)
    return path, mock


def test_collection_is_resumable_and_test_requires_frozen_validation(frozen_pilot):
    path, runner = frozen_pilot
    with pytest.raises(EvaluationError):
        collect(path, "test")
    runner.assert_not_called()
    validation = collect(path, "validation")
    result, _ = evaluate_manifest(validation)
    assert result["sample"]["total"] == 2
    original = {file: file.read_bytes() for file in validation.parent.rglob("*.json")}
    assert collect(path, "validation") == validation
    assert runner.call_count == 2
    assert all(file.read_bytes() == content for file, content in original.items())
    freeze(path, 25)
    test = collect(path, "test")
    assert evaluate_manifest(test)[0]["sample"]["total"] == 2
    assert runner.call_count == 4
    with pytest.raises(FileExistsError):
        freeze(path, 30)


def test_changed_validation_blocks_test_collection(frozen_pilot):
    path, runner = frozen_pilot
    validation = collect(path, "validation")
    freeze(path, 25)
    data = json.loads(validation.read_text())
    data["cases"][0]["label_source"] = "Changed independent source"
    validation.write_text(json.dumps(data))
    with pytest.raises(EvaluationError):
        collect(path, "test")
    assert runner.call_count == 2


def test_frozen_report_is_not_overwritten(frozen_pilot):
    path, runner = frozen_pilot
    validation = collect(path, "validation")
    report = next((validation.parent / "reports").glob("*.json"))
    report.write_text("{}")
    with pytest.raises(EvaluationError, match="not overwritten"):
        collect(path, "validation")
    assert report.read_text() == "{}"
    assert runner.call_count == 2


def test_changed_model_blocks_new_lookups(frozen_pilot, monkeypatch):
    path, runner = frozen_pilot
    monkeypatch.setattr(pilot, "SCORING_MODEL_VERSION", "changed-model")
    with pytest.raises(EvaluationError, match="model changed"):
        collect(path, "validation")
    runner.assert_not_called()


def test_failed_jobs_stay_in_manifest_and_are_not_replayed(frozen_pilot):
    path, runner = frozen_pilot
    runner.side_effect = RuntimeError("private-provider-error")
    manifest = collect(path, "validation")
    summary, _ = evaluate_manifest(manifest)
    assert summary["sample"]["total"] == summary["sample"]["abstained"] == 2
    assert summary["conditional_metrics"]["accuracy"] is None
    assert collect(path, "validation") == manifest
    assert runner.call_count == 2
    for report in (manifest.parent / "reports").glob("*.json"):
        assert "private-provider-error" not in report.read_text()
    with pytest.raises(EvaluationError, match="planned scoring model"):
        freeze(path, 25)


def test_cli_errors_do_not_leak_candidate_urls(candidates, tmp_path, capsys):
    path, data = candidates
    data["cases"][0]["url"] = "https://127.0.0.1/private-token"
    path.write_text(json.dumps(data))
    assert main(["prepare", "--candidates", str(path), "--output-dir", str(tmp_path / "bad")]) == 2
    assert "private-token" not in capsys.readouterr().err


@pytest.mark.parametrize("interval", [-1, 61, float("nan"), float("inf")])
def test_invalid_request_spacing_is_rejected_before_reading_a_plan(tmp_path, interval):
    with pytest.raises(EvaluationError, match="between 0 and 60"):
        collect(tmp_path / "missing.json", "validation", vt_interval=interval)
