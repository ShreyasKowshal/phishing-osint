from html.parser import HTMLParser
import json
from pathlib import Path

import pytest

from evaluation.__main__ import main
from evaluation.core import EvaluationError, evaluate_manifest, percentile, render_evaluation_html, write_outputs
from evaluation.demo import create_demo, demo_job
from reports import build_report, render_json, snapshot_digest
from scorer import SCORING_MODEL_VERSION


def write_dataset(directory, snapshots, labels, *, kind="synthetic"):
    directory.mkdir(parents=True, exist_ok=True)
    reports = directory / "reports"
    reports.mkdir(exist_ok=True)
    manifest = {"schema_version": "1.0", "dataset_id": "test-fixture", "kind": kind, "split": "test",
                "description": "Test fixture dataset; not measured real-world accuracy.", "cases": []}
    for index, (snapshot, label) in enumerate(zip(snapshots, labels, strict=True)):
        case_id = f"case-{index}"
        relative = f"reports/{case_id}.json"
        (directory / relative).write_text(render_json(build_report(snapshot)), encoding="utf-8")
        manifest["cases"].append({"id": case_id, "report": relative, "label": label,
                                  "label_source": "Independent label placeholder used by tests only.", "labeled_at": "2026-01-01T00:00:00Z"})
    path = directory / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


def edit_json(path, mutate):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    mutate(data)
    Path(path).write_text(json.dumps(data), encoding="utf-8")


def rewrite_snapshot(path, mutate):
    def change(document):
        mutate(document["investigation"])
        document["snapshot_sha256"] = snapshot_digest(document["investigation"])
    edit_json(path, change)


def test_demo_exercises_errors_and_abstentions_without_accuracy_claims(tmp_path):
    path = create_demo(tmp_path)
    before = {entry: entry.read_bytes() for entry in path.parent.rglob("*.json")}
    evaluation, inputs = evaluate_manifest(path)
    assert evaluation["dataset"]["kind"] == "synthetic"
    assert evaluation["counts"] == {"true_positive": 2, "false_positive": 1, "true_negative": 1, "false_negative": 1,
                                    "abstained_phishing": 1, "abstained_benign": 1}
    assert evaluation["sample"]["total"] == 7
    assert evaluation["sample"]["decision_coverage"] == pytest.approx(5 / 7)
    metrics = evaluation["conditional_metrics"]
    assert metrics["precision"] == metrics["recall"] == metrics["f1"] == pytest.approx(2 / 3)
    assert metrics["accuracy"] == pytest.approx(3 / 5)
    assert metrics["false_positive_rate"] == 0.5
    assert evaluation["end_to_end"]["phishing_detection_rate"] == 0.5  # abstained phishing is included
    assert evaluation["end_to_end"]["correct_resolution_rate"] == pytest.approx(3 / 7)
    assert evaluation["model_versions"] == [SCORING_MODEL_VERSION]
    assert "SYNTHETIC DEMONSTRATION" in evaluation["warnings"][0]
    assert before == {entry: entry.read_bytes() for entry in before}
    assert len(inputs) == 8


def test_abstentions_are_not_reclassified_even_at_threshold_zero(tmp_path):
    path = create_demo(tmp_path)
    result, _ = evaluate_manifest(path, threshold=0)
    assert result["sample"]["abstained"] == 2
    assert result["counts"]["abstained_phishing"] == result["counts"]["abstained_benign"] == 1


def test_custom_threshold_is_recorded_and_uses_frozen_scores(tmp_path):
    path = create_demo(tmp_path)
    result, _ = evaluate_manifest(path, threshold=50)
    assert result["threshold"] == 50
    assert result["counts"]["true_positive"] == 1
    assert result["counts"]["false_positive"] == 0
    assert result["counts"]["false_negative"] == 2


@pytest.mark.parametrize("threshold", [-1, 101, True, 25.0, "25"])
def test_invalid_thresholds_fail_before_reading_files(tmp_path, threshold):
    with pytest.raises(EvaluationError, match="Threshold"):
        evaluate_manifest(tmp_path / "missing.json", threshold=threshold)


def test_all_inconclusive_has_no_conditional_accuracy(tmp_path):
    path = write_dataset(tmp_path, [demo_job("uncertain", unavailable_vt=True)], ["phishing"])
    result, _ = evaluate_manifest(path)
    assert result["sample"]["decided"] == 0
    assert all(value is None for value in result["conditional_metrics"].values())
    assert result["end_to_end"]["phishing_detection_rate"] == 0
    assert "Not defined" in render_evaluation_html(result)
    assert any("Only one" in warning for warning in result["warnings"])


def test_no_actual_phishing_has_undefined_detection_rate(tmp_path):
    path = write_dataset(tmp_path, [demo_job("benign")], ["benign"])
    result, _ = evaluate_manifest(path)
    assert result["end_to_end"]["phishing_detection_rate"] is None
    assert result["conditional_metrics"]["accuracy"] == 1
    assert result["conditional_metrics"]["precision"] is None


def test_partial_positive_decisions_are_counted_and_disclosed(tmp_path):
    snapshot = demo_job("partial-positive", flagged=True, unavailable_vt=True)
    path = write_dataset(tmp_path, [snapshot], ["phishing"])
    result, _ = evaluate_manifest(path)
    assert result["counts"]["true_positive"] == 1
    assert result["sample"]["partial_scoring_decisions"] == 1
    assert any("partial scoring" in warning for warning in result["warnings"])


def test_unversioned_legacy_reports_are_explicit(tmp_path):
    snapshot = demo_job("legacy")
    del snapshot["result"]["risk"]["model_version"]
    path = write_dataset(tmp_path, [snapshot], ["benign"])
    result, _ = evaluate_manifest(path)
    assert result["model_versions"] == ["unrecorded"]
    assert any("Legacy" in warning for warning in result["warnings"])


def test_mixed_versions_are_rejected(tmp_path):
    first, second = demo_job("v1"), demo_job("v2")
    second["result"]["risk"]["model_version"] = "different-model"
    path = write_dataset(tmp_path, [first, second], ["benign", "benign"])
    with pytest.raises(EvaluationError, match="Mixed scoring"):
        evaluate_manifest(path)


def test_tampered_snapshot_does_not_generate_metrics(tmp_path):
    path = write_dataset(tmp_path, [demo_job("original")], ["benign"])
    report = tmp_path / "reports/case-0.json"
    edit_json(report, lambda document: document["investigation"]["result"]["risk"].update(score=100, label="CRITICAL"))
    with pytest.raises(EvaluationError, match="fingerprint"):
        evaluate_manifest(path)


@pytest.mark.parametrize("duplicate", ["case_id", "investigation", "url"])
def test_duplicate_cases_or_targets_are_rejected(tmp_path, duplicate):
    first, second = demo_job("first"), demo_job("second")
    if duplicate == "investigation":
        second["id"] = first["id"]
    elif duplicate == "url":
        second["url"] = first["url"]
    path = write_dataset(tmp_path, [first, second], ["benign", "benign"])
    if duplicate == "case_id":
        edit_json(path, lambda manifest: manifest["cases"][1].update(id=manifest["cases"][0]["id"]))
    with pytest.raises(EvaluationError, match="Duplicate"):
        evaluate_manifest(path)


@pytest.mark.parametrize("reference", ["../outside.json", "/outside.json", "https://example.com/report.json", "reports/not-json.html"])
def test_report_paths_cannot_escape_or_fetch_remote_data(tmp_path, reference):
    path = write_dataset(tmp_path, [demo_job("paths")], ["benign"])
    edit_json(path, lambda manifest: manifest["cases"][0].update(report=reference))
    with pytest.raises(EvaluationError):
        evaluate_manifest(path)


@pytest.mark.parametrize("change", [
    lambda manifest: manifest["cases"][0].update(label="unknown"),
    lambda manifest: manifest["cases"][0].update(label_source=""),
    lambda manifest: manifest["cases"][0].update(labeled_at="2026-01-01T00:00:00"),
    lambda manifest: manifest.update(cases=[]),
    lambda manifest: manifest.update(unexpected=True),
])
def test_manifest_requires_labels_provenance_timezones_and_cases(tmp_path, change):
    path = write_dataset(tmp_path, [demo_job("invalid-manifest")], ["benign"])
    edit_json(path, change)
    with pytest.raises(EvaluationError, match="Invalid manifest"):
        evaluate_manifest(path)


@pytest.mark.parametrize("risk_changes", [{"score": True}, {"score": 100, "label": "LOW"}, {"score": -1},
                                         {"label": "INCONCLUSIVE", "assessment_status": "complete"}])
def test_inconsistent_saved_assessments_are_rejected(tmp_path, risk_changes):
    path = write_dataset(tmp_path, [demo_job("invalid-risk")], ["benign"])
    rewrite_snapshot(tmp_path / "reports/case-0.json", lambda snapshot: snapshot["result"]["risk"].update(risk_changes))
    with pytest.raises(EvaluationError, match="inconsistent"):
        evaluate_manifest(path)


def test_report_type_and_timestamps_are_validated(tmp_path):
    path = write_dataset(tmp_path, [demo_job("time")], ["benign"])
    rewrite_snapshot(tmp_path / "reports/case-0.json", lambda snapshot: snapshot.update(finished_at="2025-01-01T00:00:00Z"))
    with pytest.raises(EvaluationError):
        evaluate_manifest(path)


def test_missing_or_invalid_json_report_has_safe_error(tmp_path):
    path = write_dataset(tmp_path, [demo_job("read-error")], ["benign"])
    (tmp_path / "reports/case-0.json").write_text("private-input-not-to-echo", encoding="utf-8")
    with pytest.raises(EvaluationError) as raised:
        evaluate_manifest(path)
    assert "case-0" in str(raised.value)
    assert "private-input-not-to-echo" not in str(raised.value)


def test_output_files_do_not_include_raw_url_query_strings(tmp_path):
    snapshot = demo_job("query")
    snapshot["url"] += "?sensitive=do-not-copy-to-metrics"
    path = write_dataset(tmp_path / "inputs", [snapshot], ["benign"])
    result, inputs = evaluate_manifest(path)
    files = write_outputs(result, tmp_path / "outputs", protected_paths=inputs)
    assert all("do-not-copy-to-metrics" not in file.read_text(encoding="utf-8") for file in files)
    assert json.loads(files[0].read_text(encoding="utf-8")) == result


class Elements(HTMLParser):
    def __init__(self, content):
        super().__init__()
        self.tags = []
        self.feed(content)

    def handle_starttag(self, tag, attributes):
        self.tags.append((tag, dict(attributes)))


def test_untrusted_label_provenance_is_inert_in_html(tmp_path):
    path = write_dataset(tmp_path, [demo_job("html")], ["benign"])
    attack = '</td><script>alert(1)</script><img src="https://attacker.example/">'
    edit_json(path, lambda manifest: manifest.update(description=attack))
    edit_json(path, lambda manifest: manifest["cases"][0].update(label_source=attack))
    result, _ = evaluate_manifest(path)
    html = render_evaluation_html(result)
    assert "&lt;script&gt;" in html
    assert not any(tag in {"script", "img", "iframe", "link", "object", "embed"} for tag, _ in Elements(html).tags)
    assert any(tag == "meta" and attrs.get("http-equiv") == "Content-Security-Policy" for tag, attrs in Elements(html).tags)


def test_output_cannot_overwrite_an_input(tmp_path):
    path = create_demo(tmp_path / "demo")
    evaluation, _ = evaluate_manifest(path)
    protected = tmp_path / "evaluation-summary.json"
    protected.write_text("protected", encoding="utf-8")
    with pytest.raises(EvaluationError, match="overwrite"):
        write_outputs(evaluation, tmp_path, protected_paths=[protected])
    assert protected.read_text(encoding="utf-8") == "protected"


def test_synthetic_inputs_are_not_silently_replaced(tmp_path):
    create_demo(tmp_path)
    with pytest.raises(EvaluationError, match="already exist"):
        create_demo(tmp_path)


def test_marked_synthetic_snapshots_cannot_be_misrepresented_as_labeled_data(tmp_path):
    path = write_dataset(tmp_path, [demo_job("marked")], ["benign"], kind="labeled")
    with pytest.raises(EvaluationError, match="Marked synthetic"):
        evaluate_manifest(path)


def test_unmarked_labeled_data_still_discloses_unverified_ground_truth(tmp_path):
    snapshot = demo_job("unmarked")
    del snapshot["synthetic_fixture"]
    path = write_dataset(tmp_path, [snapshot], ["benign"], kind="labeled")
    result, _ = evaluate_manifest(path)
    assert result["dataset"]["kind"] == "labeled"
    assert any("not independently verified" in warning for warning in result["warnings"])


def test_individual_demo_exports_are_also_labeled_as_synthetic():
    report = build_report(demo_job("synthetic-header"))
    assert report["executive_summary"].startswith("SYNTHETIC FIXTURE")


def test_recorded_duration_percentiles_are_not_evaluation_runtime(tmp_path):
    first, second = demo_job("short"), demo_job("long")
    second["finished_at"] = "2026-01-01T00:00:06+00:00"
    path = write_dataset(tmp_path, [first, second], ["benign", "benign"])
    result, _ = evaluate_manifest(path)
    timing = result["recorded_durations"]["lookup_only"]
    assert timing["count"] == 2
    assert timing["p50_seconds"] == 4
    assert timing["p95_seconds"] == pytest.approx(5.8)
    assert percentile([], 0.95) is None
    assert percentile([3], 0.95) == 3


def test_cli_demo_and_manifest_paths_are_usable(tmp_path, capsys):
    output = tmp_path / "demo"
    assert main(["--demo", "--output-dir", str(output)]) == 0
    assert "SYNTHETIC DEMONSTRATION ONLY" in capsys.readouterr().out
    assert (output / "evaluation-summary.html").exists()
    assert main(["--manifest", str(output / "synthetic-inputs/manifest.json"), "--threshold", "50",
                 "--output-dir", str(tmp_path / "second-summary")]) == 0
    assert (tmp_path / "second-summary/evaluation-summary.json").exists()


def test_cli_failure_returns_nonzero_and_no_metrics(tmp_path, capsys):
    output = tmp_path / "failed"
    assert main(["--manifest", str(tmp_path / "missing.json"), "--output-dir", str(output)]) == 2
    assert "Evaluation failed" in capsys.readouterr().err
    assert not output.exists()
