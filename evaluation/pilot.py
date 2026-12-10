"""Prepare labels before collection, then freeze lookup-only pilot evidence."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random
import sys
import time
from unittest.mock import patch
from uuid import NAMESPACE_URL, uuid5

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, field_validator
import requests

from diagnostics.lookup_only import traced_request
from evaluation.core import EvaluationError, LabeledCase, Manifest, evaluate_manifest, read_json
from jobs import InvestigationWorkers
from main import background_runner
from reports import build_report, render_json, snapshot_digest
from scorer import SCORING_MODEL_VERSION
from storage import InvestigationStore
from targets import normalize_url, target_details


class Candidate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,80}$")
    url: str
    label: str = Field(pattern=r"^(phishing|benign)$")
    label_source: str = Field(min_length=5, max_length=3000)
    labeled_at: AwareDatetime
    campaign_id: str | None = Field(default=None, min_length=1, max_length=200)

    @field_validator("url")
    @classmethod
    def public_target(cls, value):
        return normalize_url(value)


class Candidates(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    schema_version: str = Field(pattern=r"^1\.0$")
    dataset_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,70}$")
    description: str = Field(min_length=1, max_length=4000)
    cases: list[Candidate] = Field(min_length=4, max_length=40)


class PlannedCase(Candidate):
    split: str = Field(pattern=r"^(validation|test)$")
    domain_group: str


class Plan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: str = Field(pattern=r"^1\.0$")
    dataset_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,70}$")
    description: str = Field(min_length=1, max_length=4000)
    created_at: AwareDatetime
    source_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    model_version: str
    seed: int
    cases: list[PlannedCase] = Field(min_length=4, max_length=40)


def validate_groups(cases):
    ids, targets, domains, campaigns = set(), set(), set(), set()
    for case in cases:
        host, root, _ = target_details(case.url)
        group = root or host
        if case.id in ids or case.url in targets:
            raise EvaluationError("Pilot has a duplicate case ID or normalized URL.")
        if group in domains or (case.campaign_id and case.campaign_id in campaigns):
            raise EvaluationError("Pilot requires one case per registered domain/IP and known campaign; remove related duplicates before splitting.")
        if isinstance(case, PlannedCase) and case.domain_group != group:
            raise EvaluationError("Planned domain group does not match its target.")
        ids.add(case.id)
        targets.add(case.url)
        domains.add(group)
        if case.campaign_id:
            campaigns.add(case.campaign_id)
    if any(count < 2 for count in [sum(case.label == label for case in cases) for label in ("phishing", "benign")]):
        raise EvaluationError("Pilot needs at least two independently labeled cases of each class.")


def prepare(candidates_path, output_dir, *, seed=42):
    candidates_path, output_dir = Path(candidates_path).resolve(), Path(output_dir).resolve()
    try:
        candidates = Candidates.model_validate(read_json(candidates_path))
    except ValidationError:
        raise EvaluationError("Invalid candidate labels, target, timestamp, or provenance. No lookups were made.") from None
    validate_groups(candidates.cases)
    planned = []
    # Split each class before seeing any provider results; input order has no effect.
    rng = random.Random(seed)
    for label in ("phishing", "benign"):
        cases = sorted((case for case in candidates.cases if case.label == label), key=lambda case: case.id)
        rng.shuffle(cases)
        for index, case in enumerate(cases):
            host, root, _ = target_details(case.url)
            planned.append({**case.model_dump(mode="json"), "domain_group": root or host,
                            "split": "validation" if index < len(cases) // 2 else "test"})
    payload = {"schema_version": "1.0", "dataset_id": candidates.dataset_id,
               "description": candidates.description, "seed": seed,
               "created_at": datetime.now(timezone.utc).isoformat(),
               "source_sha256": hashlib.sha256(candidates_path.read_bytes()).hexdigest(),
               "model_version": SCORING_MODEL_VERSION, "cases": sorted(planned, key=lambda case: case["id"])}
    document = {"plan": payload, "plan_sha256": snapshot_digest(payload)}
    output_dir.mkdir(parents=True, exist_ok=False)
    path = output_dir / "plan.json"
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return path


def load_plan(path):
    document = read_json(path)
    try:
        if set(document) != {"plan", "plan_sha256"} or snapshot_digest(document["plan"]) != document["plan_sha256"]:
            raise ValueError()
        plan = Plan.model_validate(document["plan"])
    except (ValueError, KeyError, TypeError):
        raise EvaluationError("Invalid pilot plan or fingerprint. Prepare a new plan from the candidate labels.") from None
    validate_groups(plan.cases)
    for split in ("validation", "test"):
        if {case.label for case in plan.cases if case.split == split} != {"phishing", "benign"}:
            raise EvaluationError("Each split must contain both classes.")
    return plan, document["plan_sha256"]


def collect(plan_path, split, *, vt_interval=0):
    if split not in {"validation", "test"}:
        raise EvaluationError("Choose the validation or test split.")
    if not 0 <= vt_interval <= 60:
        raise EvaluationError("VirusTotal request spacing must be between 0 and 60 seconds.")
    plan_path = Path(plan_path).resolve()
    plan, digest = load_plan(plan_path)
    if plan.model_version != SCORING_MODEL_VERSION:
        raise EvaluationError("Scoring model changed since planning. Prepare a new pilot.")
    if split == "test":
        validate_decision(plan_path)
    directory = plan_path.parent / split
    reports = directory / "reports"
    if directory.is_symlink() or reports.is_symlink():
        raise EvaluationError("Pilot output directories cannot be symbolic links.")
    reports.mkdir(parents=True, exist_ok=True)
    binding = directory / "plan-sha256.txt"
    if binding.exists():
        if binding.read_text(encoding="utf-8").strip() != digest:
            raise EvaluationError("This split already belongs to a different pilot plan.")
    else:
        with binding.open("x", encoding="utf-8") as file:
            file.write(digest + "\n")
    cases = [case for case in plan.cases if case.split == split]
    # The existing durable queue handles interruption without replaying running jobs.
    store = InvestigationStore(directory / "investigations.sqlite3")
    workers = InvestigationWorkers(store, background_runner, worker_count=1)
    trace = []
    with patch("requests.request", traced_request(requests.request, trace, vt_interval=vt_interval)):
        workers.start()
        try:
            for case in cases:
                request_key = str(uuid5(NAMESPACE_URL, digest + "/" + case.id))
                job = store.create({"url": case.url, "ip": None, "submit_scans": False,
                                    "_urlscan_visibility": "private"}, max_pending=50, request_key=request_key)
                deadline = time.monotonic() + 120
                while job["state"] in {"queued", "running"}:
                    if time.monotonic() >= deadline:
                        raise EvaluationError("Pilot polling deadline reached. Resume with the same command; saved jobs will be reused.")
                    time.sleep(0.25)
                    job = store.get(job["id"])
                if job["request"]["submit_scans"] or job.get("synthetic_fixture"):
                    raise EvaluationError("Pilot requires real lookup-only snapshots.")
                report_path = reports / (case.id + ".json")
                if report_path.exists():
                    existing = read_json(report_path)
                    if existing.get("snapshot_sha256") != snapshot_digest(job) or existing.get("investigation") != job:
                        raise EvaluationError("A frozen report differs from its saved job; it was not overwritten.")
                else:
                    with report_path.open("x", encoding="utf-8") as file:
                        file.write(render_json(build_report(job)))
                print(f"{case.id}: {job['state']}", flush=True)
        finally:
            workers.stop()
    if any(entry.get("blocked") for entry in trace):
        raise EvaluationError("An unexpected provider request was blocked. Inspect saved evidence before continuing.")
    manifest = Manifest(schema_version="1.0", dataset_id=plan.dataset_id + "-" + split, kind="labeled", split=split,
                        description=plan.description + " Labels were fixed before lookup; historical/public labels are not current analyst verification.",
                        cases=[LabeledCase(id=case.id, report="reports/" + case.id + ".json", label=case.label,
                                           label_source=case.label_source, labeled_at=case.labeled_at) for case in cases])
    output = directory / "manifest.json"
    payload = manifest.model_dump(mode="json")
    if output.exists():
        if read_json(output) != payload:
            raise EvaluationError("Existing manifest differs; it was not overwritten.")
    else:
        with output.open("x", encoding="utf-8") as file:
            json.dump(payload, file, indent=2)
    return output


def validation_identity(plan_path, threshold):
    plan, digest = load_plan(plan_path)
    validation, _ = evaluate_manifest(Path(plan_path).parent / "validation/manifest.json", threshold=threshold)
    if validation["model_versions"] != [plan.model_version]:
        raise EvaluationError("Validation must include the planned scoring model before freezing a threshold.")
    expected = {case.id for case in plan.cases if case.split == "validation"}
    if {case["case_id"] for case in validation["cases"]} != expected:
        raise EvaluationError("Validation manifest does not match planned case IDs.")
    for case in validation["cases"]:
        planned = next(item for item in plan.cases if item.id == case["case_id"])
        document = read_json(Path(plan_path).parent / "validation" / case["report"])
        if (document["investigation"]["url"] != planned.url or case["label"] != planned.label or
                case["label_source"] != planned.label_source or case["labeled_at"] != planned.labeled_at.isoformat()):
            raise EvaluationError("Validation evidence or labels differ from the frozen plan.")
    return {"plan_sha256": digest, "model_version": plan.model_version, "threshold": threshold,
            "validation_manifest_sha256": validation["dataset"]["manifest_sha256"],
            "validation_snapshots": {case["case_id"]: case["snapshot_sha256"] for case in validation["cases"]}}


def freeze(plan_path, threshold):
    identity = validation_identity(plan_path, threshold)
    decision = {**identity, "fixed_at": datetime.now(timezone.utc).isoformat()}
    path = Path(plan_path).parent / "decision.json"
    with path.open("x", encoding="utf-8") as file:
        json.dump({"decision": decision, "decision_sha256": snapshot_digest(decision)}, file, indent=2)
    return path


def validate_decision(plan_path):
    document = read_json(Path(plan_path).parent / "decision.json")
    try:
        decision = document["decision"]
        if snapshot_digest(decision) != document["decision_sha256"]:
            raise ValueError()
        expected = validation_identity(plan_path, decision["threshold"])
        if any(decision.get(key) != value for key, value in expected.items()):
            raise ValueError()
    except (ValueError, KeyError, TypeError):
        raise EvaluationError("Threshold decision or validation evidence changed. Test collection is blocked.") from None
    return decision


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m evaluation.pilot",
                                     description="Prepare independent labels offline, then collect lookup-only frozen evidence.")
    actions = parser.add_subparsers(dest="action", required=True)
    prep = actions.add_parser("prepare", help="Offline: validate labels and create disjoint class-balanced splits.")
    prep.add_argument("--candidates", type=Path, required=True)
    prep.add_argument("--output-dir", type=Path, required=True)
    prep.add_argument("--seed", type=int, default=42)
    run = actions.add_parser("collect", help="Live: consume API quota; never visit target pages or submit fresh scans.")
    run.add_argument("--plan", type=Path, required=True)
    run.add_argument("--split", choices=("validation", "test"), required=True)
    run.add_argument("--vt-interval", type=float, default=16,
                     help="Minimum seconds between VirusTotal lookups, default 16. Adjust for your account quota.")
    lock = actions.add_parser("freeze", help="Freeze a validation-selected threshold before collecting test evidence.")
    lock.add_argument("--plan", type=Path, required=True)
    lock.add_argument("--threshold", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == "prepare":
            path = prepare(args.candidates, args.output_dir, seed=args.seed)
        elif args.action == "freeze":
            path = freeze(args.plan, args.threshold)
        else:
            path = collect(args.plan, args.split, vt_interval=args.vt_interval)
    except (EvaluationError, OSError) as error:
        print("Pilot failed: " + (str(error) if isinstance(error, EvaluationError) else
                                  "Could not safely create or access pilot files. Use a new preparation directory."), file=sys.stderr)
        return 2
    except Exception:
        print("Pilot could not complete. Inspect local configuration and saved progress; no raw provider errors are printed.", file=sys.stderr)
        return 2
    print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
