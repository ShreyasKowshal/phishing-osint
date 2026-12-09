"""Validate a labeled manifest, audit report snapshots, and calculate metrics."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
from html import escape
import json
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError

from reports import REPORT_STYLE, snapshot_digest, table, items


class EvaluationError(Exception):
    pass


class LabeledCase(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,80}$")
    report: str = Field(min_length=1, max_length=500)
    label: Literal["phishing", "benign"]
    label_source: str = Field(min_length=5, max_length=3000)
    labeled_at: AwareDatetime


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    schema_version: Literal["1.0"]
    dataset_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,80}$")
    kind: Literal["synthetic", "labeled"]
    split: Literal["validation", "test"]
    description: str = Field(min_length=1, max_length=5000)
    cases: list[LabeledCase] = Field(min_length=1, max_length=10000)


def reject_nonfinite(value):
    raise ValueError("Non-finite JSON number")


def read_input(path):
    try:
        raw = Path(path).read_bytes()
        return json.loads(raw.decode("utf-8-sig"), parse_constant=reject_nonfinite), hashlib.sha256(raw).hexdigest()
    except (OSError, UnicodeError, ValueError):
        raise EvaluationError("Could not read a valid JSON input file.") from None


def read_json(path):
    return read_input(path)[0]


def load_manifest(path):
    try:
        data, digest = read_input(path)
        return Manifest.model_validate(data), digest
    except ValidationError as error:
        fields = "; ".join(".".join(str(part) for part in issue["loc"]) + ": " + issue["msg"]
                           for issue in error.errors(include_input=False, include_url=False))
        raise EvaluationError("Invalid manifest: " + fields) from None


def resolve_report(base, reference):
    relative = Path(reference)
    if relative.is_absolute() or relative.suffix.lower() != ".json":
        raise EvaluationError("Report references must be relative JSON paths inside the manifest directory.")
    candidate = (base / relative).resolve()
    if not candidate.is_relative_to(base):
        raise EvaluationError("Report path leaves the manifest directory.")
    return candidate


def aware_time(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Missing timezone")
    return parsed


def audit_report(document, case, threshold):
    """Evaluate the stored score, preserving abstentions and legacy metadata."""
    prefix = f"Case {case.id}: "
    try:
        if document["schema_version"] not in {"1.0", "1.1"}:
            raise ValueError("Unsupported report schema version")
        if document["report_type"] not in {"final", "interim"}:
            raise ValueError("Invalid report type")
        snapshot = document["investigation"]
        if document["snapshot_sha256"] != snapshot_digest(snapshot):
            raise ValueError("Snapshot fingerprint does not match")
        identifier = str(UUID(snapshot["id"]))
        target = snapshot["url"]
        parsed = urlsplit(target)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Invalid saved HTTP target")
        if snapshot["state"] not in {"queued", "running", "completed", "failed", "interrupted"}:
            raise ValueError("Invalid saved job state")
        exported_at = aware_time(document["generated_at"]).isoformat()
        snapshot_at = aware_time(snapshot["updated_at"]).isoformat()
        risk = (snapshot.get("result") or {}).get("risk")
        final = snapshot["state"] == "completed" and isinstance(risk, dict)
        if (document["report_type"] == "final") != final:
            raise ValueError("Report type and saved job state disagree")
        score, risk_label, model = None, None, None
        prediction, reason, assessment = None, "No completed assessment", None
        if final:
            score = risk["score"]
            risk_label = risk["label"]
            model = risk.get("model_version", "unrecorded")
            assessment = risk["assessment_status"]
            if type(score) is not int or not 0 <= score <= 100:
                raise ValueError("Score must be an integer from 0 to 100")
            if not isinstance(model, str) or not model.strip():
                raise ValueError("Invalid model version")
            expected = "CRITICAL" if score >= 75 else "HIGH" if score >= 50 else "MEDIUM" if score >= 25 else "LOW"
            if assessment not in {"complete", "partial"}:
                raise ValueError("Invalid scoring completeness")
            if risk_label == "INCONCLUSIVE":
                if score >= 25 or assessment != "partial":
                    raise ValueError("Invalid inconclusive assessment")
                reason = "INCONCLUSIVE saved assessment"
            else:
                if risk_label != expected or (assessment == "partial" and score < 25):
                    raise ValueError("Risk label and saved score disagree")
                prediction = "phishing" if score >= threshold else "benign"
                reason = f"Saved score {'at or above' if score >= threshold else 'below'} threshold {threshold}"
        duration = None
        if final and snapshot.get("started_at") and snapshot.get("finished_at"):
            duration = (aware_time(snapshot["finished_at"]) - aware_time(snapshot["started_at"])).total_seconds()
            if duration < 0:
                raise ValueError("Negative investigation duration")
        return {"case_id": case.id, "report": case.report, "investigation_id": identifier,
                "hostname": parsed.hostname, "group": (snapshot.get("result") or {}).get("root_domain") or parsed.hostname,
                "label": case.label, "label_source": case.label_source, "labeled_at": case.labeled_at.isoformat(),
                "prediction": prediction, "reason": reason, "score": score, "risk_label": risk_label,
                "model_version": model, "assessment_status": assessment, "snapshot_sha256": document["snapshot_sha256"],
                "snapshot_updated_at": snapshot_at, "exported_at": exported_at,
                "duration_seconds": duration,
                "synthetic_fixture": snapshot.get("synthetic_fixture") is True or (snapshot.get("result") or {}).get("synthetic_fixture") is True,
                "mode": "fresh_submissions" if snapshot.get("request", {}).get("submit_scans") else "lookup_only",
                "_target": target}
    except (ValueError, TypeError, KeyError, AttributeError):
        # Report bodies may contain sensitive URLs. Do not echo failed input data.
        raise EvaluationError(prefix + "Invalid or inconsistent exported report, timestamps, score, or snapshot fingerprint.") from None


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def percentile(values, fraction):
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def summarize(manifest, audited, threshold, manifest_hash):
    counts = {"true_positive": 0, "false_positive": 0, "true_negative": 0, "false_negative": 0,
              "abstained_phishing": 0, "abstained_benign": 0}
    for case in audited:
        if case["prediction"] is None:
            counts["abstained_" + case["label"]] += 1
        elif case["label"] == "phishing":
            counts["true_positive" if case["prediction"] == "phishing" else "false_negative"] += 1
        else:
            counts["false_positive" if case["prediction"] == "phishing" else "true_negative"] += 1
    tp, fp, tn, fn = (counts[key] for key in ("true_positive", "false_positive", "true_negative", "false_negative"))
    decided = tp + fp + tn + fn
    total = len(audited)
    versions = sorted({case["model_version"] for case in audited if case["model_version"] is not None})
    if manifest.kind != "synthetic" and any(case["synthetic_fixture"] for case in audited):
        raise EvaluationError("Marked synthetic snapshots require a synthetic manifest; they cannot be presented as a labeled real-data evaluation.")
    if len(versions) > 1:
        raise EvaluationError("Mixed scoring model versions. Evaluate each version in a separate manifest.")
    warnings = [
        "Labels and their provenance are supplied by the dataset author, not independently verified by this tool.",
        "Conditional precision, recall, F1, accuracy and false-positive rate describe decided cases only; inspect abstentions and coverage alongside them.",
        "The snapshot digest verifies consistency with the exported snapshot, not authenticity, label correctness, or provider findings.",
        "Freeze the threshold on separate validation data before evaluating a test set. Avoid domain or campaign overlap between those sets.",
    ]
    if manifest.kind == "synthetic":
        warnings.insert(0, "SYNTHETIC DEMONSTRATION: these results are pipeline checks, not real-world accuracy or performance evidence.")
    if len({case["label"] for case in audited}) < 2:
        warnings.append("Only one ground-truth class is present; this dataset cannot characterize both phishing and benign behavior.")
    if "unrecorded" in versions:
        warnings.append("Legacy snapshots lack a scoring model version; the scoring rules used for them cannot be verified.")
    groups = Counter(case["group"] for case in audited)
    if any(number > 1 for number in groups.values()):
        warnings.append("Some cases share a registered domain or host; these observations may be correlated and should not be treated as independent samples.")
    partial_decisions = sum(case["prediction"] is not None and case["assessment_status"] == "partial" for case in audited)
    if partial_decisions:
        warnings.append(f"{partial_decisions} decided cases have partial scoring evidence; their positive findings were retained by the platform.")
    durations = {}
    for mode in ("lookup_only", "fresh_submissions"):
        values = [case["duration_seconds"] for case in audited if case["mode"] == mode and case["duration_seconds"] is not None]
        durations[mode] = {"count": len(values), "p50_seconds": percentile(values, 0.5), "p95_seconds": percentile(values, 0.95)}
    return {"schema_version": "1.0", "generated_at": datetime.now(timezone.utc).isoformat(),
            "dataset": {"id": manifest.dataset_id, "kind": manifest.kind, "split": manifest.split,
                        "description": manifest.description, "manifest_sha256": manifest_hash},
            "threshold": threshold, "model_versions": versions, "counts": counts,
            "sample": {"total": total, "decided": decided, "abstained": total - decided,
                       "decision_coverage": ratio(decided, total), "distinct_groups": len(groups),
                       "partial_scoring_decisions": partial_decisions},
            "conditional_metrics": {"precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
                                    "f1": ratio(2 * tp, 2 * tp + fp + fn), "accuracy": ratio(tp + tn, decided),
                                    "false_positive_rate": ratio(fp, fp + tn)},
            "end_to_end": {"phishing_detection_rate": ratio(tp, tp + fn + counts["abstained_phishing"]),
                           "correct_resolution_rate": ratio(tp + tn, total)},
            "recorded_durations": durations, "warnings": warnings,
            "cases": [{key: value for key, value in case.items() if not key.startswith("_")} for case in audited]}


def evaluate_manifest(path, *, threshold=25):
    if type(threshold) is not int or not 0 <= threshold <= 100:
        raise EvaluationError("Threshold must be an integer from 0 to 100.")
    path = Path(path).resolve()
    manifest, digest = load_manifest(path)
    case_ids, investigation_ids, targets = set(), set(), set()
    audited, input_paths = [], {path}
    for case in manifest.cases:
        if case.id in case_ids:
            raise EvaluationError("Duplicate case ID in manifest.")
        case_ids.add(case.id)
        report_path = resolve_report(path.parent, case.report)
        input_paths.add(report_path)
        try:
            document = read_json(report_path)
        except EvaluationError:
            raise EvaluationError(f"Case {case.id}: could not read a valid JSON investigation report.") from None
        audit = audit_report(document, case, threshold)
        if audit["investigation_id"] in investigation_ids or audit["_target"] in targets:
            raise EvaluationError("Duplicate investigation or exact target URL would count the same case more than once.")
        investigation_ids.add(audit["investigation_id"])
        targets.add(audit["_target"])
        audited.append(audit)
    return summarize(manifest, audited, threshold, digest), input_paths


def percentage(value):
    return "Not defined" if value is None else f"{value:.1%}"


def render_evaluation_html(evaluation):
    dataset = evaluation["dataset"]
    counts, sample = evaluation["counts"], evaluation["sample"]
    banner = "SYNTHETIC DEMONSTRATION — NOT REAL-WORLD ACCURACY" if dataset["kind"] == "synthetic" else "USER-LABELED DATASET — LABELS NOT INDEPENDENTLY VERIFIED"
    matrix = [("Phishing", counts["true_positive"], counts["false_negative"], counts["abstained_phishing"]),
              ("Benign", counts["false_positive"], counts["true_negative"], counts["abstained_benign"])]
    metrics = [(name.replace("_", " ").title(), percentage(value)) for name, value in evaluation["conditional_metrics"].items()]
    end_to_end = [(name.replace("_", " ").title(), percentage(value)) for name, value in evaluation["end_to_end"].items()]
    timings = [(mode.replace("_", " "), data["count"],
                "Not available" if data["p50_seconds"] is None else f"{data['p50_seconds']:.3f}",
                "Not available" if data["p95_seconds"] is None else f"{data['p95_seconds']:.3f}")
               for mode, data in evaluation["recorded_durations"].items()]
    audit = [(case["case_id"], case["hostname"], case["label"], case["prediction"] or "ABSTAIN", case["score"], case["reason"],
              case["label_source"], case["labeled_at"]) for case in evaluation["cases"]]
    return f'''<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Evaluation — {escape(dataset['id'])}</title><style>{REPORT_STYLE}</style></head><body><main>
<header><p class="eyebrow">PHISHING OSINT INVESTIGATOR · OFFLINE EVALUATION</p><h1>Evaluation report</h1>
<div class="assessment"><strong>{escape(banner)}</strong><p>{escape(dataset['description'])}</p></div></header>
<h2>Evaluation protocol</h2>{table(['Field', 'Value'], [('Dataset', dataset['id']), ('Declared split', dataset['split']), ('Score threshold', evaluation['threshold']), ('Scoring models', ', '.join(evaluation['model_versions']) or 'No completed assessments'), ('Cases', sample['total']), ('Decided', sample['decided']), ('Abstained', sample['abstained']), ('Decision coverage', percentage(sample['decision_coverage'])), ('Distinct domain/host groups', sample['distinct_groups']), ('Decisions with partial scoring', sample['partial_scoring_decisions']), ('Manifest SHA-256', dataset['manifest_sha256']), ('Exported (UTC)', evaluation['generated_at'])])}
<h2>Confusion matrix with abstentions</h2>{table(['Actual label', 'Predicted phishing', 'Predicted benign', 'Abstained'], matrix)}
<h2>Metrics on decided cases</h2><p class="notice">These metrics exclude abstentions. Undefined ratios are shown as Not defined, never 100%.</p>{table(['Metric', 'Value'], metrics)}
<h2>End-to-end outcomes</h2><p class="notice">Phishing detection rate is true positives divided by all labeled phishing cases, including abstentions. Correct resolution rate is correct decided cases divided by every case.</p>{table(['Metric', 'Value'], end_to_end)}
<h2>Recorded pipeline durations</h2><p class="notice">Durations come from saved start/finish timestamps, grouped by submission mode. Synthetic timestamps are not performance measurements. No provider calls were made during evaluation.</p>{table(['Mode', 'Count', 'Median seconds', '95th percentile seconds'], timings)}
<h2>Case audit</h2><p class="notice">Hosts are shown without URL paths or query strings. The JSON summary also records snapshot fingerprints and source timestamps.</p>{table(['Case', 'Host', 'Actual', 'Predicted', 'Score', 'Decision reason', 'Label provenance', 'Labeled at'], audit)}
<h2>Interpretation and limitations</h2>{items(evaluation['warnings'])}
</main></body></html>'''


def write_outputs(evaluation, output_dir, *, protected_paths=()):
    output_dir = Path(output_dir).resolve()
    paths = [output_dir / "evaluation-summary.json", output_dir / "evaluation-summary.html"]
    protected = {Path(path).resolve() for path in protected_paths}
    if any(path.resolve() in protected for path in paths):
        raise EvaluationError("Output would overwrite an input manifest or report.")
    output_dir.mkdir(parents=True, exist_ok=True)
    paths[0].write_text(json.dumps(evaluation, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    paths[1].write_text(render_evaluation_html(evaluation), encoding="utf-8")
    return paths
